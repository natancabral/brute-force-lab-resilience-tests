use std::sync::Arc;

use super::new_id;
use crate::application::port::inbound::{
    CreateProductInput, DeleteProductInput, PatchProductInput, ProductUseCase, UpdateProductInput,
};
use crate::application::port::outbound::{Clock, EventPublisher, ProductRepository};
use crate::domain::{DomainError, DomainResult, Event, EventType, Page, Product};

pub struct ProductService {
    products: Arc<dyn ProductRepository>,
    events: Arc<dyn EventPublisher>,
    clock: Arc<dyn Clock>,
}

impl ProductService {
    pub fn new(products: Arc<dyn ProductRepository>, events: Arc<dyn EventPublisher>, clock: Arc<dyn Clock>) -> Self {
        ProductService { products, events, clock }
    }

    fn find(&self, id: &str) -> DomainResult<Product> {
        self.products.find_by_id(id)?.ok_or(DomainError::ProductNotFound)
    }

    fn save_update(&self, mut p: Product, requester_id: &str) -> DomainResult<Product> {
        validate_fields(&p)?;
        let expected = p.version;
        p.version += 1;
        p.updated_at = self.clock.now();
        self.products.update(&p, expected)?;
        self.events.publish(
            Event::new(EventType::ProductUpdated, requester_id, "").with("product_id", p.id.clone()),
        );
        Ok(p)
    }
}

fn validate_fields(p: &Product) -> DomainResult<()> {
    let name_len = p.name.chars().count();
    if p.sku.trim().is_empty() || p.sku.chars().count() > 64 {
        return Err(DomainError::Validation("sku is required"));
    }
    if !(1..=120).contains(&name_len) {
        return Err(DomainError::Validation("name must be 1 to 120 characters"));
    }
    if p.description.chars().count() > 2000 {
        return Err(DomainError::Validation("description must be at most 2000 characters"));
    }
    if p.price_cents < 0 || p.stock < 0 {
        return Err(DomainError::Validation("priceCents and stock must be >= 0"));
    }
    Ok(())
}

fn can_modify(owner_id: &str, requester_id: &str, is_admin: bool) -> bool {
    is_admin || owner_id == requester_id
}

impl ProductUseCase for ProductService {
    fn get(&self, id: &str) -> DomainResult<Product> {
        self.find(id)
    }

    fn search(&self, q: &str, page: i64, size: i64) -> DomainResult<Page<Product>> {
        let size = if (1..=100).contains(&size) { size } else { 20 };
        let page = page.max(0);
        let (items, total) = self.products.search(q, page, size)?;
        Ok(Page { items, page, size, total })
    }

    fn create(&self, input: CreateProductInput) -> DomainResult<Product> {
        let now = self.clock.now();
        let p = Product {
            id: new_id(),
            sku: input.sku,
            name: input.name,
            description: input.description,
            price_cents: input.price_cents,
            stock: input.stock,
            active: input.active,
            owner_id: input.owner_id,
            created_at: now,
            updated_at: now,
            version: 1,
        };
        validate_fields(&p)?;
        if self.products.exists_by_sku(&p.sku)? {
            return Err(DomainError::SkuTaken);
        }
        self.products.create(&p)?;
        self.events.publish(
            Event::new(EventType::ProductCreated, &p.owner_id, "")
                .with("product_id", p.id.clone())
                .with("sku", p.sku.clone()),
        );
        Ok(p)
    }

    fn update(&self, input: UpdateProductInput) -> DomainResult<Product> {
        let mut p = self.find(&input.id)?;
        if !can_modify(&p.owner_id, &input.requester_id, input.is_admin) {
            return Err(DomainError::Forbidden);
        }
        if input.version != p.version {
            return Err(DomainError::VersionConflict);
        }
        p.sku = input.sku;
        p.name = input.name;
        p.description = input.description;
        p.price_cents = input.price_cents;
        p.stock = input.stock;
        p.active = input.active;
        self.save_update(p, &input.requester_id)
    }

    fn patch(&self, input: PatchProductInput) -> DomainResult<Product> {
        let mut p = self.find(&input.id)?;
        if !can_modify(&p.owner_id, &input.requester_id, input.is_admin) {
            return Err(DomainError::Forbidden);
        }
        if input.version != p.version {
            return Err(DomainError::VersionConflict);
        }
        if let Some(v) = input.sku {
            p.sku = v;
        }
        if let Some(v) = input.name {
            p.name = v;
        }
        if let Some(v) = input.description {
            p.description = v;
        }
        if let Some(v) = input.price_cents {
            p.price_cents = v;
        }
        if let Some(v) = input.stock {
            p.stock = v;
        }
        if let Some(v) = input.active {
            p.active = v;
        }
        self.save_update(p, &input.requester_id)
    }

    fn delete(&self, input: DeleteProductInput) -> DomainResult<()> {
        let p = self.find(&input.id)?;
        if !input.is_admin {
            return Err(DomainError::Forbidden);
        }
        self.products.delete(&p.id)?;
        self.events.publish(
            Event::new(EventType::ProductDeleted, &input.requester_id, "").with("product_id", p.id),
        );
        Ok(())
    }
}
