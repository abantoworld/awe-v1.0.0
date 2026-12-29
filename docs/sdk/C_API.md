# ABANTO Web Engine — C FFI API Reference

## 1. Header & Functions
```c
#include "abanto_sdk.h"

abanto_engine_t* engine = abanto_engine_init();
abanto_browser_t* browser = abanto_browser_create(engine);
abanto_browser_navigate(browser, "https://example.com");
abanto_browser_destroy(browser);
abanto_engine_shutdown(engine);
```
