ENTRY(_start)

SECTIONS
{
    . = 0;

    .text : ALIGN(16) {
        *(.text.entry)
        *(.text .text.*)
    }

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    }

    /DISCARD/ : {
        *(.eh_frame .eh_frame.*)
        *(.comment)
        *(.note .note.*)
        *(.dynamic)
        *(.dynsym)
        *(.dynstr)
        *(.got .got.*)
        *(.plt .plt.*)
        *(.rel .rel.* .rela .rela.*)
    }
}
