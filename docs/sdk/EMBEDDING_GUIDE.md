# ABANTO Web Engine — Embedding Guide

## 1. Building a Custom Browser Shell
AWE provides a headless rendering pipeline. Host applications provide:
- Window creation & event loops
- Framebuffer surface for pixel presentation (`FramebufferDevice`)
- Tab management and navigation controls
