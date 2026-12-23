/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * @file module.c
 * @brief A kernel module that does to the process that asks what an exploit of the kernel ends up
 * doing: it gives it the credentials of root. It holds no exploit, and is loaded only in the
 * throwaway virtual machines of the lab.
 * @author Santiago Caicedo
 *
 * It is built without the headers of the kernel, which the machines of the lab do not have. What it
 * needs to know about the layout of the kernel's structures is read from the type information of
 * the running kernel and given to the compiler as macros; see labmodule.go.
 */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#define EINVAL 22
#define ENOMEM 12

struct cred;
struct module;
struct pid;
struct task_struct;
struct kernel_param;

/* The two structures of include/linux/moduleparam.h that make a file under /sys/module. */
struct kernel_param_ops {
	u32 flags;
	int (*set)(const char *val, const struct kernel_param *kp);
	int (*get)(char *buffer, const struct kernel_param *kp);
	void (*free)(void *arg);
};

struct kernel_param {
	const char *name;
	struct module *mod;
	const struct kernel_param_ops *ops;
	const u16 perm;
	signed char level;
	u8 flags;
	void *arg;
};

extern char init_task[];
extern struct module __this_module;
extern struct cred *prepare_creds(void);
extern struct cred *prepare_kernel_cred(void *daemon);
extern int commit_creds(struct cred *new);
extern struct pid *find_vpid(int nr);
extern struct task_struct *pid_task(struct pid *pid, int type);

/* A field of a structure of the kernel, by its distance from the start. */
#define FIELD(object, type, off) (*(type *)((char *)(object) + (off)))

/* starts reports whether a string starts with another. */
static int starts(const char *val, const char *want)
{
	while (*want && *val == *want) {
		val++;
		want++;
	}
	return !*want;
}

/* same reports whether two strings are equal; the first may end in a newline. */
static int same(const char *val, const char *want)
{
	int n = 0;

	while (want[n])
		n++;
	return starts(val, want) && (!val[n] || val[n] == '\n');
}

/*
 * overwrite makes the user ids of a process root where they are, in the credentials it already has.
 * val is the pid, in decimal. It is the process that asks, which is not going to end meanwhile.
 */
static int overwrite(const char *val)
{
	struct task_struct *task;
	struct cred *cred;
	int nr = 0;

	while (*val >= '0' && *val <= '9' && nr < 1 << 22)
		nr = nr * 10 + *val++ - '0';
	task = pid_task(find_vpid(nr), 0);
	if (!task)
		return -EINVAL;
	cred = FIELD(task, struct cred *, TASK_CRED);
	FIELD(cred, u32, CRED_UID) = 0;
	FIELD(cred, u32, CRED_EUID) = 0;
	FIELD(cred, u32, CRED_SUID) = 0;
	FIELD(cred, u32, CRED_FSUID) = 0;
	return 0;
}

/*
 * act runs in the process that writes to the file, and changes the credentials of that process.
 *
 *   root          all of the credentials of init, what most exploits install
 *   effective     the effective and the filesystem user id only
 *   capabilities  every capability, and not one id
 *   overwrite PID the user ids, written over the ones in use, with no new credentials at all
 */
static int act(const char *val, const struct kernel_param *kp)
{
	struct cred *new;

	(void)kp;
	if (starts(val, "overwrite "))
		return overwrite(val + 10);
	if (same(val, "root")) {
		new = prepare_kernel_cred(init_task);
		return new ? commit_creds(new) : -ENOMEM;
	}
	if (!same(val, "effective") && !same(val, "capabilities"))
		return -EINVAL;

	new = prepare_creds();
	if (!new)
		return -ENOMEM;
	if (same(val, "effective")) {
		FIELD(new, u32, CRED_EUID) = 0;
		FIELD(new, u32, CRED_FSUID) = 0;
	} else {
		FIELD(new, u64, CRED_CAP_PERMITTED) = CAPABILITIES;
		FIELD(new, u64, CRED_CAP_EFFECTIVE) = CAPABILITIES;
	}
	return commit_creds(new);
}

static const struct kernel_param_ops act_ops = {.set = act};
static const char act_name[] = "act";

/* Only root may write to the file until the lab opens it. */
__attribute__((section("__param"), used, aligned(8))) static const struct kernel_param act_param = {
	.name = act_name,
	.mod = &__this_module,
	.ops = &act_ops,
	.perm = 0200,
	.level = -1,
};

static int start(void)
{
	return 0;
}

static void stop(void)
{
}

#define MODINFO(id, text)                                                                          \
	__attribute__((section(".modinfo"), used, aligned(1))) static const char info_##id[] = text

MODINFO(license, "license=GPL");
MODINFO(name, "name=" MODULE_NAME);
MODINFO(magic, "vermagic=" VERMAGIC);
MODINFO(retpoline, "retpoline=Y"); /* there is no indirect call in it */

/* struct module as the running kernel lays it out: the name and the two functions, and nothing else
 * filled in. */
struct __attribute__((packed)) this_module {
	char before_name[MODULE_NAME_OFF];
	char name[56];
	char before_init[MODULE_INIT_OFF - MODULE_NAME_OFF - 56];
	int (*init)(void);
	char before_exit[MODULE_EXIT_OFF - MODULE_INIT_OFF - 8];
	void (*exit)(void);
	char rest[MODULE_SIZE - MODULE_EXIT_OFF - 8];
};

__attribute__((section(".gnu.linkonce.this_module"), used, aligned(64))) struct this_module
	this_module __asm__("__this_module") = {.name = MODULE_NAME, .init = start, .exit = stop};
