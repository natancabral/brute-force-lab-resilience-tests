package com.example.shop.adapter.in.web;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.io.IOException;

/**
 * Rejects (413) requests whose declared Content-Length exceeds the limit, and also enforces the
 * limit on the actual bytes read (defends against a missing/understated Content-Length) by
 * wrapping the input stream in a bounded stream that throws once the cap is exceeded.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class BodySizeLimitFilter implements Filter {

    private static final long MAX_BODY_BYTES = 1_048_576; // 1 MB

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest request = (HttpServletRequest) req;
        HttpServletResponse response = (HttpServletResponse) res;

        long declared = request.getContentLengthLong();
        if (declared > MAX_BODY_BYTES) {
            reject(response, request.getRequestURI());
            return;
        }

        chain.doFilter(new BoundedBodyRequest(request), res);
    }

    private void reject(HttpServletResponse response, String instance) throws IOException {
        response.setStatus(413);
        response.setContentType("application/problem+json");
        response.getWriter().write("{\"type\":\"about:blank\",\"title\":\"Payload Too Large\"," +
                "\"status\":413,\"detail\":\"request body exceeds 1MB limit\",\"instance\":\"" + instance + "\"}");
    }

    private static class BoundedBodyRequest extends HttpServletRequestWrapper {
        BoundedBodyRequest(HttpServletRequest request) {
            super(request);
        }

        @Override
        public ServletInputStream getInputStream() throws IOException {
            ServletInputStream delegate = super.getInputStream();
            return new ServletInputStream() {
                private long readSoFar = 0;

                @Override
                public int read() throws IOException {
                    int b = delegate.read();
                    if (b != -1) {
                        readSoFar++;
                        if (readSoFar > MAX_BODY_BYTES) {
                            throw new IOException("request body exceeds limit");
                        }
                    }
                    return b;
                }

                @Override
                public int read(byte[] b, int off, int len) throws IOException {
                    int n = delegate.read(b, off, len);
                    if (n > 0) {
                        readSoFar += n;
                        if (readSoFar > MAX_BODY_BYTES) {
                            throw new IOException("request body exceeds limit");
                        }
                    }
                    return n;
                }

                @Override
                public boolean isFinished() { return delegate.isFinished(); }

                @Override
                public boolean isReady() { return delegate.isReady(); }

                @Override
                public void setReadListener(ReadListener readListener) { delegate.setReadListener(readListener); }
            };
        }
    }
}
