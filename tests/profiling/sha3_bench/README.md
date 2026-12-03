# SHA-3 / SHAKE cycle benchmark

Exact CPU cycle counts for Keccak-f[1600] and the FIPS 202 functions.
Hardware timer 1 is clocked from the CPU (`TIMER_CPU`) and counts every
cycle including flash/RAM wait states; interrupts are disabled while a
measurement runs and the counter is read only after the timer is stopped
(timers.h forbids `timer_Get` on a running CPU-clocked timer). Each figure is
the average over the listed repetitions; milliseconds assume 48 MHz.

The results are shown on two screens (any key advances). Under the headless
CEmu autotester, take a `hash` screenshot after each page.

    make ARCHIVED=NO
