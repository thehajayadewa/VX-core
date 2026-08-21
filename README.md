# VX-CORE

**VX-CORE** is a small Windows user-mode prototype for inspecting PE binaries and preparing their image layout in memory.

It currently:

* Validates PE headers and architecture
* Inspects image sections
* Detects the Import Directory
* Reads the Entry Point and image size
* Reserves memory for the image

This is **not a full sandbox or PE loader yet**. It doesn't execute the target image, resolve imports, or handle relocations.

The goal is simple: **understand the PE image before touching execution.**

> Experimental project focused on Windows internals, PE analysis, and defensive security research.

**Status:** Early prototype
**Platform:** Windows
**Language:** C++
