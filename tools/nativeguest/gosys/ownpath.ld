/* The layout of ownpath.c's flat binary: the code with its entry first, read-only data; the hook's data
   follows it. */
OUTPUT_FORMAT(elf64-littleaarch64)
ENTRY(own_path_entry)
SECTIONS
{
  . = 0;
  .text     : { KEEP(*(.text.own_path_entry)) *(.text .text.*) }
  .rodata   : { . = ALIGN(16); *(.rodata .rodata.*) . = ALIGN(16); own_path_data = .; }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.gnu*) *(.interp) }
}
