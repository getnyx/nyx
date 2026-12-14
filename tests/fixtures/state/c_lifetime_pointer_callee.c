#include <stdlib.h>

/* Calls through a local pointer that holds one known function take that
   function's effect on the argument. */

static void fp_release(char *p)
{
	free(p);
}

static void fp_keep(char *p)
{
	(void)p;
}

void fp_freed_then_released(void)
{
	void (*drop)(char *) = fp_release;
	char *p = malloc(8);
	free(p);
	drop(p);
}

void fp_freed_then_kept(void)
{
	void (*drop)(char *) = fp_keep;
	char *p = malloc(8);
	free(p);
	drop(p);
}

void fp_released_once(void)
{
	void (*drop)(char *) = &fp_release;
	char *p = malloc(8);
	if (p == NULL)
		return;
	(*drop)(p);
}
