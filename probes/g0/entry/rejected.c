/* Deliberately not linked or run: G0 permits no relocation in the fixture's text. */
extern unsigned long long not_in_the_fixture(void);
unsigned long long g0_kernel_entry(void) { return not_in_the_fixture(); }
