package com.example.shop.adapter.out.ratelimit;

import com.example.shop.application.port.out.RateLimiterPort;
import com.example.shop.config.AppProperties;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Hand-rolled in-memory continuous token bucket (chosen over Bucket4j to avoid an extra
 * third-party dependency). One bucket per key: capacity {@code limit}, refilled at
 * {@code limit / windowSeconds} tokens per second. Unlike a fixed window there is no boundary at
 * which the full limit can be spent twice back to back. Buckets and IP violation/ban state are
 * cleaned up periodically to bound memory use.
 */
@Component
public class TokenBucketRateLimiterAdapter implements RateLimiterPort {

    private static final class Bucket {
        double tokens;
        long lastRefillMillis;

        Bucket(double tokens, long lastRefillMillis) {
            this.tokens = tokens;
            this.lastRefillMillis = lastRefillMillis;
        }
    }

    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();
    private final Map<String, AtomicInteger> violations = new ConcurrentHashMap<>();
    private final Map<String, Long> bannedUntilEpochSec = new ConcurrentHashMap<>();

    private final AppProperties props;

    public TokenBucketRateLimiterAdapter(AppProperties props) {
        this.props = props;
    }

    @Override
    public Result tryConsume(String key, int limit, int windowSeconds) {
        long now = System.currentTimeMillis();
        double capacity = Math.max(1, limit);
        double ratePerMilli = capacity / (windowSeconds * 1000.0);
        Bucket bucket = buckets.computeIfAbsent(key, k -> new Bucket(capacity, now));

        synchronized (bucket) {
            bucket.tokens = Math.min(capacity, bucket.tokens + (now - bucket.lastRefillMillis) * ratePerMilli);
            bucket.lastRefillMillis = now;
            if (bucket.tokens >= 1) {
                bucket.tokens -= 1;
                return Result.allow();
            }
            long retryAfter = (long) Math.ceil((1 - bucket.tokens) / ratePerMilli / 1000.0);
            return Result.deny(Math.max(1, retryAfter));
        }
    }

    @Override
    public void recordViolation(String ip) {
        int count = violations.computeIfAbsent(ip, k -> new AtomicInteger(0)).incrementAndGet();
        if (count >= props.getRateLimit().getBanViolationThreshold()) {
            long until = (System.currentTimeMillis() / 1000) + props.getRateLimit().getBanDurationSeconds();
            bannedUntilEpochSec.put(ip, until);
            violations.remove(ip);
        }
    }

    @Override
    public boolean isBanned(String ip) {
        Long until = bannedUntilEpochSec.get(ip);
        if (until == null) return false;
        long now = System.currentTimeMillis() / 1000;
        if (now >= until) {
            bannedUntilEpochSec.remove(ip);
            return false;
        }
        return true;
    }

    @Override
    public long banRetryAfterSeconds(String ip) {
        Long until = bannedUntilEpochSec.get(ip);
        if (until == null) return 0;
        return Math.max(0, until - (System.currentTimeMillis() / 1000));
    }

    /** Periodic cleanup to bound memory: drops buckets/violation counters that have gone stale. */
    @Scheduled(fixedDelay = 60_000)
    public void cleanup() {
        long now = System.currentTimeMillis() / 1000;
        buckets.entrySet().removeIf(e -> now - e.getValue().lastRefillMillis / 1000 > 3600);
        bannedUntilEpochSec.entrySet().removeIf(e -> now >= e.getValue());
    }
}
