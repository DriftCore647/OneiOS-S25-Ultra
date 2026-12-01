/*
 * Host test of hosted 0117 (kernel/tests/host.sh builds it): oneios_service_manager_pick, taken from
 * 0117-service-manager-boot-addon.patch's own lines into pick.c. Checks: the Data seed's oneios-init first, the boot
 * addon's only when the seed has none, none when neither has one.
 */
#include <stdio.h>
#include "pick.c"

static int failures;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

int
main(void)
{
	CHECK(oneios_service_manager_pick(1, 1) == 1);   /* both: the seed's */
	CHECK(oneios_service_manager_pick(1, 0) == 1);
	CHECK(oneios_service_manager_pick(0, 1) == 2);   /* the S25 Ultra's store today: the addon's */
	CHECK(oneios_service_manager_pick(0, 0) == 0);   /* ENOENT, as before 0117 */
	return failures != 0;
}
