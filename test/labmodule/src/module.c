/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * @file module.c
 * @brief A kernel module that does to the process that asks what an exploit of the kernel ends up
 * doing: it gives it the credentials of root, or has the kernel start a program of its own. It
 * holds no exploit, and is loaded only in the throwaway virtual machines of the lab.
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

/* The shortest of the strings that write_over changes has this many bytes in the kernel. */
#define SETTING_MAX 128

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

/* asker returns the task with the pid that val says, in decimal. */
static struct task_struct *asker(const char *val)
{
	int nr = 0;

	while (*val >= '0' && *val <= '9' && nr < 1 << 22)
		nr = nr * 10 + *val++ - '0';
	return pid_task(find_vpid(nr), 0);
}

/* overwrite makes the user ids of a task root where they are, in the credentials it already has. */
static int overwrite(struct task_struct *task)
{
	struct cred *cred;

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
 * replace has a task point to the credentials of root, with nobody told. A task has two pointers:
 * to who it is for the others, and to who it acts as. With both unset the first stays as it was,
 * and whoever asks about the process is told that it is an ordinary one.
 */
static int replace(struct task_struct *task, int both)
{
	struct cred *new;

	if (!task)
		return -EINVAL;
	new = prepare_kernel_cred(init_task);
	if (!new)
		return -ENOMEM;
	if (both) {
		/* One more reference, for the second pointer. The old credentials keep theirs. */
		FIELD(new, u32, CRED_USAGE)++;
		FIELD(task, struct cred *, TASK_REAL_CRED) = new;
	}
	FIELD(task, struct cred *, TASK_CRED) = new;
	return 0;
}

/*
 * write_over puts a string in place of one that the kernel keeps at a fixed address, without the
 * end of the line. The address is 0 when it is not known.
 */
static int write_over(unsigned long address, const char *val)
{
	char *to = (char *)address;
	int n;

	if (!address)
		return -EINVAL;
	for (n = 0; n < SETTING_MAX - 1 && val[n] && val[n] != '\n'; n++)
		to[n] = val[n];
	to[n] = 0;
	return 0;
}

/*
 * act runs in the process that writes to the file, and changes the credentials of that process.
 *
 *   root          all of the credentials of init, what most exploits install
 *   effective     the effective and the filesystem user id only
 *   capabilities  every capability, and not one id
 *
 * The rest install nothing. They take the pid of the process that asks, which is not going to end
 * meanwhile:
 *
 *   overwrite PID the user ids, written over the ones in use
 *   replace PID   both pointers of the task, to other credentials
 *   act-as PID    only the pointer to the credentials it acts with
 *
 * And these do nothing to the process. They change what the kernel starts by itself, as root:
 *
 *   modprobe PATH the program that loads a module
 *   core PATTERN  what is done with the memory of a program that crashed
 */
static int act(const char *val, const struct kernel_param *kp)
{
	struct cred *new;

	(void)kp;
	if (starts(val, "overwrite "))
		return overwrite(asker(val + 10));
	if (starts(val, "replace "))
		return replace(asker(val + 8), 1);
	if (starts(val, "act-as "))
		return replace(asker(val + 7), 0);
	if (starts(val, "modprobe "))
		return write_over(MODPROBE_PATH, val + 9);
	if (starts(val, "core "))
		return write_over(CORE_PATTERN, val + 5);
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
#ifdef INTREE
/* What a module that was built with the kernel says of itself. Nothing checks it but a signature.
 */
MODINFO(intree, "intree=Y");
#endif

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
