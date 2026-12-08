/* SPDX-License-Identifier: Apache-2.0 */
.syntax unified
.cpu cortex-m4
.thumb

.section .isr_vector,"a",%progbits
.word _estack
.word Reset_Handler
.rept 14
.word Default_Handler
.endr

.section .text.Reset_Handler,"ax",%progbits
.global Reset_Handler
.type Reset_Handler, %function
.thumb_func
Reset_Handler:
	cpsid i
	ldr r0, =_sidata
	ldr r1, =_sdata
	ldr r2, =_edata
.Lcopy:
	cmp r1, r2
	bhs .Lclear_setup
	ldrb r3, [r0], #1
	strb r3, [r1], #1
	b .Lcopy
.Lclear_setup:
	ldr r1, =_sbss
	ldr r2, =_ebss
	movs r3, #0
.Lclear:
	cmp r1, r2
	bhs .Lrun
	strb r3, [r1], #1
	b .Lclear
.Lrun:
	bl main
	ldr r1, =boot_result
	str r0, [r1]
.global boot_done
.type boot_done, %function
.thumb_func
boot_done:
	b boot_done
.size Reset_Handler, . - Reset_Handler

.section .text.Default_Handler,"ax",%progbits
.global Default_Handler
.type Default_Handler, %function
.thumb_func
Default_Handler:
	b Default_Handler
.size Default_Handler, . - Default_Handler

.section .bss.boot_result,"aw",%nobits
.balign 4
.global boot_result
.type boot_result, %object
boot_result:
	.space 4
.size boot_result, . - boot_result
