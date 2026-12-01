package web

import "golang-api/internal/domain"

func newRateLimitEvent(kind, ip string) domain.Event {
	t := domain.EventRateLimited
	if kind == "IpBanned" {
		t = domain.EventIpBanned
	}
	return domain.Event{
		Type:  t,
		Actor: "anonymous",
		IP:    ip,
	}
}
