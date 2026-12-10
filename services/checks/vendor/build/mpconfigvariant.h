// A sandbox for programs other people wrote (provably.fast services/checks). The pyscript
// variant's features, but with a garbage collector that runs during a program (no split heap;
// ASYNCIFY lets it scan the stack), the VM hook that the host counts steps with, and no
// JavaScript modules at all.
#define MICROPY_CONFIG_ROM_LEVEL                (MICROPY_CONFIG_ROM_LEVEL_FULL_FEATURES)
#define MICROPY_PY_WEAKREF                      (1)
#define MICROPY_VARIANT_ENABLE_JS_HOOK          (1)
#define MICROPY_PY_JS                           (0)
#define MICROPY_PY_JSFFI                        (0)
