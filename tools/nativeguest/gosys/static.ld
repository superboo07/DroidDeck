/* The layout of static.c's flat binary, as gosys.ld's without a trailer; the hook's data follows it. */
OUTPUT_FORMAT(elf64-littleaarch64)
ENTRY(static_entry)
SECTIONS
{
  . = 0;
  .hdr      : { KEEP(*(.hdr)) }
  .text     : { . = ALIGN(16); KEEP(*(.text.static_entry)) *(.text .text.*) }
  .rodata   : { . = ALIGN(16); *(.rodata .rodata.*) . = ALIGN(16); own_path_data = .; }
  /DISCARD/ : { *(.thunks) *(.comment) *(.note*) *(.eh_frame*) *(.gnu*) *(.interp) }
}
