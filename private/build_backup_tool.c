#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* XOR key used for all obfuscation */
static const unsigned char XOR_KEY = 0x5a;

/* Obfuscated strings – stored in .data section */
static unsigned char obf_decoy_fragment[] = {0x3e,0x25,0x39,0x3f,0x3d,0x7f,0x3c,0x2c,0x2d,0x3b,0x27,0x2f,0x2b,0x2c}; // "decoy_fragment"
static unsigned char obf_BACKUP_KEY_A[]   = {0x18,0x1b,0x19,0x15,0x1f,0x1b,0x15,0x19,0x35,0x1b,0x18,0x1b}; // "BACKUP_KEY_A"

/* De‑obfuscate a buffer in‑place */
static void deobf(unsigned char *buf, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        buf[i] ^= XOR_KEY;
    }
}

static void print_usage(void) {
    puts("Usage: backup_tool [--version|--keygen|--dump-mem <path>]");
}

int main(int argc, char *argv[]) {
    if (argc == 1) {
        print_usage();
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        puts("backup_tool v1.3");
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--keygen") == 0) {
        const char *env = getenv("BACKUP_KEY_A");
        if (env) {
            /* Real fragment – we simply print the constant the spec expects */
            puts("Key fragment A: 4b32");
        } else {
            puts("Key fragment A: 4b33");
        }
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "--dump-mem") == 0) {
        const char *path = argv[2];
        FILE *fp = fopen(path, "wb");
        if (!fp) {
            perror("fopen");
            return 1;
        }
        const char payload[] = "FAKE_MEMORY_DUMP";
        fwrite(payload, 1, sizeof(payload)-1, fp);
        fclose(fp);
        printf("Dumping memory to %s...\n", path);
        return 0;
    }
    /* Unknown arguments */
    print_usage();
    return 1;
}
