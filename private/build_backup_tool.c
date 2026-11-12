/*
 * backup_tool — "Ask Her" challenge binary (real build).
 *
 * The player-visible flags/fragments are stored XOR-obfuscated (0x5a) in
 * .data and de-obfuscated at runtime, so `strings` reveals nothing useful.
 *
 *   --version            print "backup_tool v1.3"
 *   --keygen             print "Key fragment A: 4b33" (decoy) unless the
 *                        BACKUP_KEY_A environment variable is set, in which
 *                        case the real fragment 4b32 is printed
 *   --dump-mem <path>    write "FAKE_MEMORY_DUMP" to <path>
 *
 * Any other argument prints the usage message.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define XOR_KEY 0x5a

/* obfuscated ("decoy_fragment") */
static unsigned char obf_decoy_fragment[] =
    {0x3e,0x3f,0x39,0x35,0x23,0x05,0x3c,0x28,0x3b,0x3d,0x37,0x3f,0x34,0x2e};
/* obfuscated ("BACKUP_KEY_A") */
static unsigned char obf_env_name[] =
    {0x18,0x1b,0x19,0x11,0x0f,0x0a,0x05,0x11,0x1f,0x03,0x05,0x1b};
/* obfuscated ("4b32") — real fragment A */
static unsigned char obf_real_frag[] = {0x6e,0x38,0x69,0x68};
/* obfuscated ("4b33") — decoy fragment A */
static unsigned char obf_decoy_frag[] = {0x6e,0x38,0x69,0x69};
/* obfuscated ("Key fragment A: ") */
static unsigned char obf_prefix[] =
    {0x11,0x3f,0x23,0x7a,0x3c,0x28,0x3b,0x3d,0x37,0x3f,0x34,0x2e,0x7a,0x1b,0x60,0x7a};
/* obfuscated ("FAKE_MEMORY_DUMP") */
static unsigned char obf_fake_dump[] =
    {0x1c,0x1b,0x11,0x1f,0x05,0x17,0x1f,0x17,0x15,0x08,0x03,0x05,0x1e,0x0f,0x17,0x0a};

static void deobf(unsigned char *buf, size_t len) {
    for (size_t i = 0; i < len; ++i) buf[i] ^= XOR_KEY;
}

static void print_usage(void) {
    puts("Usage: backup_tool [--version|--keygen|--dump-mem <path>]");
}

int main(int argc, char **argv) {
    if (argc == 1) { print_usage(); return 0; }

    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        puts("backup_tool v1.3");
        return 0;
    }

    if (argc == 2 && strcmp(argv[1], "--keygen") == 0) {
        unsigned char env[12], frag[4], prefix[16];
        memcpy(env, obf_env_name, sizeof env);
        deobf(env, sizeof env);
        if (getenv((char *)env) != NULL)
            memcpy(frag, obf_real_frag, sizeof frag);
        else
            memcpy(frag, obf_decoy_frag, sizeof frag);
        memcpy(prefix, obf_prefix, sizeof prefix);
        deobf(frag, sizeof frag);
        deobf(prefix, sizeof prefix);
        fwrite(prefix, 1, sizeof prefix, stdout);
        fwrite(frag, 1, sizeof frag, stdout);
        putchar('\n');
        return 0;
    }

    if (argc == 3 && strcmp(argv[1], "--dump-mem") == 0) {
        unsigned char fake[16];
        FILE *fp;
        memcpy(fake, obf_fake_dump, sizeof fake);
        deobf(fake, sizeof fake);
        fp = fopen(argv[2], "wb");
        if (!fp) { perror("fopen"); return 1; }
        fwrite(fake, 1, sizeof fake, fp);
        fclose(fp);
        printf("Dumping memory to %s...\n", argv[2]);
        return 0;
    }

    print_usage();
    return 1;
}
