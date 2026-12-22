ENTRY(_start)

SECTIONS {
    . = 0;
    .text : {
        *(.text.entry)
        *(.text .text.*)
    }
    .rodata : {
        *(.rodata .rodata.*)
    }
    /DISCARD/ : {
        *(.comment)
        *(.eh_frame*)
        *(.note*)
        *(.got*)
        *(.plt*)
        *(.rela*)
        *(.data*)
        *(.bss*)
        *(.dynamic*)
        *(.dynsym*)
        *(.dynstr*)
        *(.hash*)
        *(.gnu.hash*)
    }
}
