# ABANTO Web Engine — Rust API Reference

## 1. Engine Initialization
```rust
let config = AbantoConfig::default();
let mut engine = AbantoEngine::new(config);
```

## 2. Navigation & Document Lifecycle
```rust
let mut browser = engine.create_browser_instance();
browser.navigate("https://example.com");
```
