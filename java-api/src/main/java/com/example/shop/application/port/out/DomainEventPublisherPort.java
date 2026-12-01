package com.example.shop.application.port.out;

public interface DomainEventPublisherPort {
    void publish(Object event);
}
