# ABANTO Web Engine — C++ RAII API Reference

## 1. Usage Example
```cpp
#include "abanto_sdk.hpp"

Abanto::Engine engine;
auto browser = engine.CreateBrowser();
browser.Navigate("https://example.com");
```
