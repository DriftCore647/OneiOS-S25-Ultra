/*
 * Host test of hosted 0115's choice of processes (kernel/tests/host.sh builds it): oneios_malloc_reclaim_wants, taken
 * from 0115-malloc-deferred-reclaim.patch's own lines into wants.c. Checks: a name matches the executable's last path
 * component exactly, anywhere in the comma-separated list; a prefix, a suffix, a directory name or another case does not;
 * empty names in the list, an empty list and a path ending in '/' match nothing.
 */
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "wants.c"

static int failures;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

int
main(void)
{
	const char *bb = "/usr/libexec/backboardd";
	const char *sb = "/System/Library/CoreServices/SpringBoard.app/SpringBoard";

	CHECK(oneios_malloc_reclaim_wants("backboardd", bb));
	CHECK(oneios_malloc_reclaim_wants("backboardd,SpringBoard", bb));
	CHECK(oneios_malloc_reclaim_wants("backboardd,SpringBoard", sb));
	CHECK(oneios_malloc_reclaim_wants("x,,SpringBoard,", sb));
	CHECK(oneios_malloc_reclaim_wants("SpringBoard", "SpringBoard"));

	CHECK(!oneios_malloc_reclaim_wants("backboard", bb));            /* a prefix */
	CHECK(!oneios_malloc_reclaim_wants("backboarddd", bb));          /* longer */
	CHECK(!oneios_malloc_reclaim_wants("ackboardd", bb));            /* a suffix */
	CHECK(!oneios_malloc_reclaim_wants("libexec", bb));              /* a directory */
	CHECK(!oneios_malloc_reclaim_wants("SpringBoard.app", sb));      /* the bundle, not the executable */
	CHECK(!oneios_malloc_reclaim_wants("springboard", sb));          /* case */
	CHECK(!oneios_malloc_reclaim_wants("", bb));                     /* empty list */
	CHECK(!oneios_malloc_reclaim_wants(",,", bb));                   /* only empty names */
	CHECK(!oneios_malloc_reclaim_wants("backboardd", "/usr/libexec/")); /* no last component */
	CHECK(!oneios_malloc_reclaim_wants("cameracaptured", bb));

	if (failures == 0) {
		printf("0115: oneios_malloc_reclaim_wants: 15 cases\n");
	}
	return failures != 0;
}
