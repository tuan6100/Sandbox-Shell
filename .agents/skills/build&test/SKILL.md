---
name: build and test
description: Build and test the source code with cmake in unix-like environment
---

## Overview
Run below command to run all test located in tests directory (create a new test if needed).
Currently, this project prioritizes support for Unix-like systems. If the OS is windows (powershell or cmd),
it should be run in wsl, so please add 'wsl' prefix before each command.

Only run build command after all tests passed.

### Unit Test 
```shell
ctest --test-dir build
```

### Integration Test 
Not implemented, Please add more if possible.


### Build
```shell
cmake --build build
```
After build to an executable file, run valgrind to detect memory leak, data races, cache performance, etc