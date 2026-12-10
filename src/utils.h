/*
 * utils.h - small helpers (sysfs, string, password prompt)
 */

#ifndef UTILS_H
# define UTILS_H

# include <stddef.h>

int		str_contains_ci(const char *haystack, const char *needle);
int		read_sysfs_int(const char *path, int base);
int		read_sysfs_str(const char *path, char *out, size_t sz);
void	prompt_password(char *buf, size_t sz);

#endif
