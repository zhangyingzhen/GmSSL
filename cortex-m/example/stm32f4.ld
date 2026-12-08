/* SPDX-License-Identifier: Apache-2.0 */
ENTRY(Reset_Handler)

/* The test runner can link the original, larger reference at a larger limit. */
MEMORY {
	FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = DEFINED(reference_flash_bytes) ? reference_flash_bytes : 64K
	RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 128K
}

_estack = ORIGIN(RAM) + LENGTH(RAM);
_stack_min = 4096;

SECTIONS {
	.text : {
		KEEP(*(.isr_vector))
		*(.text .text.*)
		. = ALIGN(4);
	} > FLASH
	.rodata : {
		*(.rodata .rodata.*)
		. = ALIGN(4);
	} > FLASH
	.ARM.extab : { *(.ARM.extab* .gnu.linkonce.armextab.*) } > FLASH
	.ARM.exidx : { *(.ARM.exidx* .gnu.linkonce.armexidx.*) } > FLASH
	.data : {
		_sdata = .;
		*(.data .data.*)
		. = ALIGN(4);
		_edata = .;
	} > RAM AT > FLASH
	_sidata = LOADADDR(.data);
	.bss (NOLOAD) : {
		_sbss = .;
		*(.bss .bss.* COMMON)
		. = ALIGN(4);
		_ebss = .;
	} > RAM
}

ASSERT(_ebss <= _estack - _stack_min, "insufficient RAM for the reserved stack")
