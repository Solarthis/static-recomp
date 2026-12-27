# Load configuration that points at the linker's list of address-taken functions (/guard:cf).
# Data only: no guard checks are compiled in, and nothing here is called.
.section .rdata,"dr"
.globl _load_config_used
.p2align 3
_load_config_used:
  .long 320
  .fill 108, 1, 0
  .quad 0, 0                      # guard check and dispatch pointers: unused
  .quad __guard_fids_table        # offset 128
  .quad __guard_fids_count
  .long __guard_flags
  .fill 172, 1, 0
