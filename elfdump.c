
// elfdump.c
// Ultra-verbose ELF32/ELF64 (little-endian) dumper with stitching/loader-style interpretation.
// - Full file hexdump with byte classification (EHDR/PHDR/SHDR/SEG/SECT/etc)
// - Writes .bin artifacts: full file copy, per-segment, per-section, tables
// - Deep logs: EHDR/PHDR/SHDR field-by-field (per-byte significance) + dynamic/symbol/reloc/hash decode
// - Loader-style simulation (NO loading/execution): PT_LOAD mapping math, vaddr->file offset translation, entry containment.
//
// Build (Linux, gcc):
//   gcc -std=c11 -Wall -Wextra -O2 -o elfdump elfdump.c
// Examples:
//   ./elfdump a.out
//   ./elfdump -vvv --outdir dump --line-bytes 16 a.out
//   ./elfdump --map-only a.out
//
// ------------------------------
// Examples (ELF32)
// ------------------------------
//   # Max learning output (recommended)
//   mkdir -p dump32
//   ./elfdump -vvv --outdir dump32 ./your32bit.elf > dump32/log.txt 2>&1

//   # Map-only (quick view of stitching/overlaps)
//   ./elfdump --map-only --line-bytes 16 ./your32bit.elf

//   # Disable artifacts (logs only)
//   ./elfdump --no-artifacts ./your32bit.elf

// ------------------------------
// Examples (ELF64)
// ------------------------------
//   # Max learning output (recommended)
//   mkdir -p dump64
//   ./elfdump -vvv --outdir dump64 ./your64bit.elf > dump64/log.txt 2>&1

//   # Reduce noise but keep structure
//   ./elfdump --no-full-hexdump ./your64bit.elf
// -----------------------------------------------------------------------------
// EDUCATIONAL GOAL (why this tool exists)
// -----------------------------------------------------------------------------
// This program is intentionally "too verbose": it is meant to teach ELF by logs.
//
// ELF has two parallel views of the same bytes:
//   1) Loader/runtime view  : Program Headers (PHDR) describe *segments*.
//      These are what an OS loader uses to map bytes into memory for execution.
//   2) Linker/tooling view  : Section Headers (SHDR) describe *sections*.
//      These are mainly for linkers, debuggers, and inspection tools.
//
// Because these are two views over the same file, overlaps are NORMAL:
//   - A PT_LOAD segment commonly includes the ELF header + PHDR table in its first page.
//   - Multiple sections usually live inside one PT_LOAD segment.
//
// Therefore, when you see an "overlap" marker in the byte-map, it usually means:
//   "This byte belongs to multiple conceptual regions" (e.g., EHDR and PT_LOAD data).
//
// The byte-map is printed as TWO rows:
//   - Primary: the most relevant classification letter for this byte
//   - Overlap: '+' if the byte is claimed by 2+ regions, '.' otherwise
// -----------------------------------------------------------------------------

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <stddef.h>
#include <limits.h>

// ----------------------------- Logging -----------------------------
typedef enum
{
    L_ERROR = 0,
    L_WARN = 1,
    L_INFO = 2,
    L_DEBUG = 3,
    L_TRACE = 4
} LogLevel;
static LogLevel g_level = L_INFO;

#define LOG_AT(lvl, ...)                                             \
    do                                                               \
    {                                                                \
        if (g_level >= (lvl))                                        \
            fprintf((lvl) <= L_WARN ? stderr : stdout, __VA_ARGS__); \
    } while (0)
#define ERR(...) LOG_AT(L_ERROR, "[ERROR] " __VA_ARGS__)
#define WARN(...) LOG_AT(L_WARN, "[WARN ] " __VA_ARGS__)
#define INFO(...) LOG_AT(L_INFO, __VA_ARGS__)
#define DEBUG(...) LOG_AT(L_DEBUG, "[DEBUG] " __VA_ARGS__)
#define TRACE(...) LOG_AT(L_TRACE, "[TRACE] " __VA_ARGS__)

static LogLevel parse_level(const char *s)
{
    if (!s)
        return L_INFO;
    if (!strcasecmp(s, "error"))
        return L_ERROR;
    if (!strcasecmp(s, "warn") || !strcasecmp(s, "warning"))
        return L_WARN;
    if (!strcasecmp(s, "info"))
        return L_INFO;
    if (!strcasecmp(s, "debug"))
        return L_DEBUG;
    if (!strcasecmp(s, "trace"))
        return L_TRACE;
    return L_INFO;
}

// ----------------------------- ELF constants -----------------------------
enum
{
    EI_MAG0 = 0,
    EI_MAG1 = 1,
    EI_MAG2 = 2,
    EI_MAG3 = 3,
    EI_CLASS = 4,
    EI_DATA = 5,
    EI_VERSION = 6,
    EI_OSABI = 7,
    EI_ABIVERSION = 8,
    EI_PAD = 9,
    EI_NIDENT = 16,

    ELFCLASS32 = 1,
    ELFCLASS64 = 2,
    ELFDATA2LSB = 1,
    EV_CURRENT = 1,

    // e_type
    ET_NONE = 0,
    ET_REL = 1,
    ET_EXEC = 2,
    ET_DYN = 3,
    ET_CORE = 4,

    // Program header types
    PT_NULL = 0,
    PT_LOAD = 1,
    PT_DYNAMIC = 2,
    PT_INTERP = 3,
    PT_NOTE = 4,
    PT_SHLIB = 5,
    PT_PHDR = 6,
    PT_TLS = 7,
    PT_GNU_EH_FRAME = 0x6474e550,
    PT_GNU_STACK = 0x6474e551,
    PT_GNU_RELRO = 0x6474e552,

    // Program header flags
    PF_X = 0x1,
    PF_W = 0x2,
    PF_R = 0x4,

    // Section header types
    SHT_NULL = 0,
    SHT_PROGBITS = 1,
    SHT_SYMTAB = 2,
    SHT_STRTAB = 3,
    SHT_RELA = 4,
    SHT_HASH = 5,
    SHT_DYNAMIC = 6,
    SHT_NOTE = 7,
    SHT_NOBITS = 8,
    SHT_REL = 9,
    SHT_SHLIB = 10,
    SHT_DYNSYM = 11,
    SHT_INIT_ARRAY = 14,
    SHT_FINI_ARRAY = 15,
    SHT_PREINIT_ARRAY = 16,
    SHT_GROUP = 17,
    SHT_SYMTAB_SHNDX = 18,
    SHT_GNU_HASH = 0x6ffffff6,

    // Section flags
    SHF_WRITE = 0x1,
    SHF_ALLOC = 0x2,
    SHF_EXECINSTR = 0x4,
    SHF_MERGE = 0x10,
    SHF_STRINGS = 0x20,
    SHF_INFO_LINK = 0x40,
    SHF_LINK_ORDER = 0x80,
    SHF_OS_NONCONFORMING = 0x100,
    SHF_GROUP = 0x200,
    SHF_TLS = 0x400,
    SHF_COMPRESSED = 0x800,
    SHF_MASKOS = 0x0ff00000,
    SHF_MASKPROC = 0xf0000000,

    SHN_UNDEF = 0,

    // Dynamic tags (subset; we log numeric for unknown)
    DT_NULL = 0,
    DT_NEEDED = 1,
    DT_PLTRELSZ = 2,
    DT_PLTGOT = 3,
    DT_HASH = 4,
    DT_STRTAB = 5,
    DT_SYMTAB = 6,
    DT_RELA = 7,
    DT_RELASZ = 8,
    DT_RELAENT = 9,
    DT_STRSZ = 10,
    DT_SYMENT = 11,
    DT_INIT = 12,
    DT_FINI = 13,
    DT_SONAME = 14,
    DT_RPATH = 15,
    DT_SYMBOLIC = 16,
    DT_REL = 17,
    DT_RELSZ = 18,
    DT_RELENT = 19,
    DT_PLTREL = 20,
    DT_DEBUG = 21,
    DT_TEXTREL = 22,
    DT_JMPREL = 23,
    DT_BIND_NOW = 24,
    DT_INIT_ARRAY = 25,
    DT_FINI_ARRAY = 26,
    DT_INIT_ARRAYSZ = 27,
    DT_FINI_ARRAYSZ = 28,
    DT_RUNPATH = 29,
    DT_FLAGS = 30,
    DT_GNU_HASH = 0x6ffffef5
};

#pragma pack(push, 1)
typedef struct
{
    unsigned char e_ident[EI_NIDENT];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} Elf64_Ehdr;

typedef struct
{
    unsigned char e_ident[EI_NIDENT];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint32_t e_entry;
    uint32_t e_phoff;
    uint32_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} Elf32_Ehdr;

typedef struct
{
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} Elf64_Phdr;

typedef struct
{
    uint32_t p_type;
    uint32_t p_offset;
    uint32_t p_vaddr;
    uint32_t p_paddr;
    uint32_t p_filesz;
    uint32_t p_memsz;
    uint32_t p_flags;
    uint32_t p_align;
} Elf32_Phdr;

typedef struct
{
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
} Elf64_Shdr;

typedef struct
{
    uint32_t sh_name;
    uint32_t sh_type;
    uint32_t sh_flags;
    uint32_t sh_addr;
    uint32_t sh_offset;
    uint32_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint32_t sh_addralign;
    uint32_t sh_entsize;
} Elf32_Shdr;

typedef struct
{
    int64_t d_tag;
    uint64_t d_val;
} Elf64_Dyn;
typedef struct
{
    int32_t d_tag;
    uint32_t d_val;
} Elf32_Dyn;

typedef struct
{
    uint32_t st_name;
    unsigned char st_info;
    unsigned char st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
} Elf64_Sym;

typedef struct
{
    uint32_t st_name;
    uint32_t st_value;
    uint32_t st_size;
    unsigned char st_info;
    unsigned char st_other;
    uint16_t st_shndx;
} Elf32_Sym;

typedef struct
{
    uint64_t r_offset;
    uint64_t r_info;
    int64_t r_addend;
} Elf64_Rela;
typedef struct
{
    uint64_t r_offset;
    uint64_t r_info;
} Elf64_Rel;
typedef struct
{
    uint32_t r_offset;
    uint32_t r_info;
    int32_t r_addend;
} Elf32_Rela;
typedef struct
{
    uint32_t r_offset;
    uint32_t r_info;
} Elf32_Rel;
#pragma pack(pop)

// ----------------------------- LE decoders -----------------------------
static uint16_t u16_le(const uint8_t *b, size_t off) { return (uint16_t)(b[off] | (b[off + 1] << 8)); }
static uint32_t u32_le(const uint8_t *b, size_t off) { return (uint32_t)(b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)); }
static uint64_t u64_le(const uint8_t *b, size_t off)
{
    return (uint64_t)b[off] |
           ((uint64_t)b[off + 1] << 8) |
           ((uint64_t)b[off + 2] << 16) |
           ((uint64_t)b[off + 3] << 24) |
           ((uint64_t)b[off + 4] << 32) |
           ((uint64_t)b[off + 5] << 40) |
           ((uint64_t)b[off + 6] << 48) |
           ((uint64_t)b[off + 7] << 56);
}

// ----------------------------- Helpers (names) -----------------------------
static const char *elf_class_str(int c) { return c == ELFCLASS32 ? "ELF32" : (c == ELFCLASS64 ? "ELF64" : "Unknown"); }
static const char *elf_data_str(int d) { return d == ELFDATA2LSB ? "Little-endian" : "Unknown"; }
static const char *etype_str(uint16_t t)
{
    switch (t)
    {
    case ET_NONE:
        return "NONE";
    case ET_REL:
        return "REL";
    case ET_EXEC:
        return "EXEC";
    case ET_DYN:
        return "DYN";
    case ET_CORE:
        return "CORE";
    default:
        return "UNKNOWN";
    }
}
static const char *ph_type_name(uint32_t t)
{
    switch (t)
    {
    case PT_NULL:
        return "NULL";
    case PT_LOAD:
        return "LOAD";
    case PT_DYNAMIC:
        return "DYNAMIC";
    case PT_INTERP:
        return "INTERP";
    case PT_NOTE:
        return "NOTE";
    case PT_SHLIB:
        return "SHLIB";
    case PT_PHDR:
        return "PHDR";
    case PT_TLS:
        return "TLS";
    case PT_GNU_EH_FRAME:
        return "GNU_EH_FRAME";
    case PT_GNU_STACK:
        return "GNU_STACK";
    case PT_GNU_RELRO:
        return "GNU_RELRO";
    default:
        return "UNKNOWN";
    }
}
static void ph_flags_str(uint32_t f, char out[8])
{
    out[0] = (f & PF_R) ? 'R' : '-';
    out[1] = (f & PF_W) ? 'W' : '-';
    out[2] = (f & PF_X) ? 'E' : '-';
    out[3] = 0;
}
static const char *sh_type_name(uint32_t t)
{
    switch (t)
    {
    case SHT_NULL:
        return "NULL";
    case SHT_PROGBITS:
        return "PROGBITS";
    case SHT_SYMTAB:
        return "SYMTAB";
    case SHT_STRTAB:
        return "STRTAB";
    case SHT_RELA:
        return "RELA";
    case SHT_HASH:
        return "HASH";
    case SHT_DYNAMIC:
        return "DYNAMIC";
    case SHT_NOTE:
        return "NOTE";
    case SHT_NOBITS:
        return "NOBITS";
    case SHT_REL:
        return "REL";
    case SHT_SHLIB:
        return "SHLIB";
    case SHT_DYNSYM:
        return "DYNSYM";
    case SHT_INIT_ARRAY:
        return "INIT_ARRAY";
    case SHT_FINI_ARRAY:
        return "FINI_ARRAY";
    case SHT_PREINIT_ARRAY:
        return "PREINIT_ARRAY";
    case SHT_GROUP:
        return "GROUP";
    case SHT_SYMTAB_SHNDX:
        return "SYMTAB_SHNDX";
    case SHT_GNU_HASH:
        return "GNU_HASH";
    default:
        return "UNKNOWN";
    }
}

static const char *dyn_tag_name(int64_t tag)
{
    switch ((uint64_t)tag)
    {
    case DT_NULL:
        return "DT_NULL";
    case DT_NEEDED:
        return "DT_NEEDED";
    case DT_PLTRELSZ:
        return "DT_PLTRELSZ";
    case DT_PLTGOT:
        return "DT_PLTGOT";
    case DT_HASH:
        return "DT_HASH";
    case DT_GNU_HASH:
        return "DT_GNU_HASH";
    case DT_STRTAB:
        return "DT_STRTAB";
    case DT_STRSZ:
        return "DT_STRSZ";
    case DT_SYMTAB:
        return "DT_SYMTAB";
    case DT_SYMENT:
        return "DT_SYMENT";
    case DT_RELA:
        return "DT_RELA";
    case DT_RELASZ:
        return "DT_RELASZ";
    case DT_RELAENT:
        return "DT_RELAENT";
    case DT_REL:
        return "DT_REL";
    case DT_RELSZ:
        return "DT_RELSZ";
    case DT_RELENT:
        return "DT_RELENT";
    case DT_JMPREL:
        return "DT_JMPREL";
    case DT_PLTREL:
        return "DT_PLTREL";
    case DT_SONAME:
        return "DT_SONAME";
    case DT_RPATH:
        return "DT_RPATH";
    case DT_RUNPATH:
        return "DT_RUNPATH";
    case DT_INIT:
        return "DT_INIT";
    case DT_FINI:
        return "DT_FINI";
    case DT_INIT_ARRAY:
        return "DT_INIT_ARRAY";
    case DT_FINI_ARRAY:
        return "DT_FINI_ARRAY";
    case DT_INIT_ARRAYSZ:
        return "DT_INIT_ARRAYSZ";
    case DT_FINI_ARRAYSZ:
        return "DT_FINI_ARRAYSZ";
    default:
        return NULL;
    }
}

// ----------------------------- Context / CLI options -----------------------------
typedef struct
{
    const char *elf_path;
    uint8_t *buf;
    size_t sz;

    int do_map;
    int map_only;
    int explain;
    int full_hexdump;

    int write_artifacts;
    const char *outdir;
    size_t line_bytes;

    // For huge logs, you can still cap previews; default 0 => no cap.
    size_t preview_cap;
} Ctx;

// ----------------------------- I/O -----------------------------
static int ensure_outdir(const char *dir)
{
    // Create output directory if needed.
    // This behaves like a minimal 'mkdir -p' for paths like 'a/b/c'.
    // NOTE: This does NOT affect shell redirections like '> dump32/log.txt';
    // the shell opens the file before running this program.
    if (!dir || strcmp(dir, ".") == 0)
        return 0;

    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", dir);

    // Strip trailing slashes.
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/')
        tmp[--len] = 0;

    // Iterate and mkdir each prefix.
    for (char *p = tmp + 1; *p; ++p)
    {
        if (*p == '/')
        {
            *p = 0;
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
            {
                ERR("mkdir('%s') failed: %s\n", tmp, strerror(errno));
                return -1;
            }
            *p = '/';
        }
    }

    if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
    {
        struct stat st;
        if (stat(tmp, &st) == 0 && S_ISDIR(st.st_mode))
            return 0;
        ERR("mkdir('%s') failed: %s\n", tmp, strerror(errno));
        return -1;
    }

    // Verify it is a directory.
    struct stat st;
    if (stat(tmp, &st) == 0)
    {
        if (S_ISDIR(st.st_mode))
            return 0;
        ERR("Output '%s' exists but is not a directory\n", tmp);
        return -1;
    }
    return 0;
}

static int write_file(const char *path, const uint8_t *data, size_t len)
{
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0)
    {
        ERR("open('%s') failed: %s\n", path, strerror(errno));
        return -1;
    }
    size_t off = 0;
    while (off < len)
    {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0)
        {
            ERR("write('%s') failed @%zu/%zu: %s\n", path, off, len, strerror(errno));
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

static int load_file(const char *path, uint8_t **out_buf, size_t *out_sz)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
    {
        ERR("open('%s') failed: %s\n", path, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0)
    {
        ERR("fstat('%s') failed: %s\n", path, strerror(errno));
        close(fd);
        return -1;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf)
    {
        ERR("malloc(%zu) failed\n", sz);
        close(fd);
        return -1;
    }
    size_t off = 0;
    while (off < sz)
    {
        ssize_t n = read(fd, buf + off, sz - off);
        if (n < 0)
        {
            ERR("read('%s') failed @%zu/%zu: %s\n", path, off, sz, strerror(errno));
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        off += (size_t)n;
    }
    close(fd);
    if (off != sz)
    {
        ERR("short read: got %zu, expected %zu\n", off, sz);
        free(buf);
        return -1;
    }
    *out_buf = buf;
    *out_sz = sz;
    return 0;
}

static void sanitize_name(char *s)
{
    for (char *p = s; *p; ++p)
    {
        if (*p == '/' || *p == '\\' || *p == ' ' || *p == '\t' || *p == ':' || *p == '\n' || *p == '\r')
            *p = '_';
    }
}

static int mul_overflow_size(size_t a, size_t b, size_t *out)
{
    if (a == 0 || b == 0)
    {
        *out = 0;
        return 0;
    }
    if (a > (SIZE_MAX / b))
        return 1;
    *out = a * b;
    return 0;
}

// ----------------------------- Regions / byte classification -----------------------------
typedef enum
{
    CLASS_NONE = '-',
    CLASS_IDENT = 'i',
    CLASS_EHDR = 'E',
    CLASS_PHDR = 'P',
    CLASS_SHDR = 'H',
    CLASS_SECT = 'S',
    CLASS_SEG = 'G',
    CLASS_DYN = 'D',
    CLASS_HASH = 'h',
    CLASS_SYM = 'Y',
    CLASS_REL = 'R',
    CLASS_OVERLAP = 'O'
} ClassCode;

typedef struct
{
    size_t start, end;
    ClassCode code;
    char label[128];
} Region;

typedef struct
{
    Region *arr;
    size_t n, cap;
} Regions;

static void regions_init(Regions *r)
{
    r->arr = NULL;
    r->n = 0;
    r->cap = 0;
}
static void regions_free(Regions *r)
{
    free(r->arr);
    r->arr = NULL;
    r->n = 0;
    r->cap = 0;
}
static void regions_push(Regions *r, size_t s, size_t e, ClassCode c, const char *label)
{
    if (s > e)
        return;
    if (r->n == r->cap)
    {
        r->cap = r->cap ? r->cap * 2 : 64;
        r->arr = (Region *)realloc(r->arr, r->cap * sizeof(Region));
        if (!r->arr)
        {
            ERR("realloc failed\n");
            exit(2);
        }
    }
    r->arr[r->n].start = s;
    r->arr[r->n].end = e;
    r->arr[r->n].code = c;
    snprintf(r->arr[r->n].label, sizeof(r->arr[r->n].label), "%s", label ? label : "");
    r->n++;
}

// NOTE: classify_byte() was an older helper that returned 'O' for overlaps.
// It became unused after the PRIMARY+OVERLAP rendering helpers were introduced.
// Removed to keep the build warning-free.

// -----------------------------------------------------------------------------
// Classification rendering helpers
// -----------------------------------------------------------------------------
// The Regions list can legitimately mark the same byte as belonging to multiple
// conceptual areas (e.g., EHDR bytes also sit inside the first PT_LOAD segment).
//
// An earlier version used a classify_byte() helper that returned 'O' for overlaps.
// However, for learning, it is more useful to show:
//   - a PRIMARY class (best/most-informative) and
//   - an OVERLAP indicator (whether it has multiple owners).
//
// These helpers do NOT change any parsing logic; they only improve rendering.

static int class_priority(ClassCode c)
{
    // Higher priority means "more structurally important" for a reader.
    switch (c)
    {
    case CLASS_IDENT:
        return 100; // e_ident bytes (magic/class/data/ABI)
    case CLASS_EHDR:
        return 90; // ELF header structure
    case CLASS_PHDR:
        return 80; // Program header table
    case CLASS_SHDR:
        return 70; // Section header table
    case CLASS_DYN:
        return 65; // Dynamic tables / dynstr
    case CLASS_SYM:
        return 60; // Symbols
    case CLASS_REL:
        return 55; // Relocations
    case CLASS_HASH:
        return 50; // Hash tables
    case CLASS_SEG:
        return 40; // Segment payload bytes
    case CLASS_SECT:
        return 30; // Section payload bytes
    case CLASS_NONE:
    default:
        return 0;
    }
}

static ClassCode classify_primary_byte(const Regions *r, size_t pos, char *out_label, size_t lablen, int *out_count)
{
    int count = 0;
    ClassCode best = CLASS_NONE;
    int best_pri = -1;
    const char *best_label = "";

    for (size_t i = 0; i < r->n; i++)
    {
        if (pos >= r->arr[i].start && pos <= r->arr[i].end)
        {
            count++;
            int pri = class_priority(r->arr[i].code);
            if (pri > best_pri)
            {
                best_pri = pri;
                best = r->arr[i].code;
                best_label = r->arr[i].label;
            }
        }
    }

    if (out_count)
        *out_count = count;
    if (out_label)
        snprintf(out_label, lablen, "%s", best_label ? best_label : "");
    return best;
}

static char overlap_marker(int count)
{
    // '.' means single-owner or none; '+' means 2+ owners.
    return (count >= 2) ? '+' : '.';
}

static void render_byte_map(const Ctx *ctx, const Regions *r)
{
    size_t width = ctx->line_bytes ? ctx->line_bytes : 16;

    INFO(" == COMPLETE PER-BYTE FILE MAP == \n");
    INFO("This is a teaching view: each file byte is shown with a PRIMARY class and an OVERLAP marker. \n");
    INFO(" Legend (PRIMARY row): \n");
    INFO("  i  : EHDR.e_ident (magic/class/endian/ABI). \n");
    INFO("  E  : ELF header bytes (Elf32_Ehdr/Elf64_Ehdr). \n");
    INFO("  P  : Program header table bytes (PHDR entries; loader runtime view). \n");
    INFO("  H  : Section header table bytes (SHDR entries; tooling/linker view). \n");
    INFO("  G  : Segment payload bytes referenced by PHDR (p_offset..p_offset+p_filesz-1). \n");
    INFO("  S  : Section payload bytes referenced by SHDR (sh_offset..sh_offset+sh_size-1), non-NOBITS. \n");
    INFO("  D  : Dynamic linking metadata (PT_DYNAMIC/.dynamic/.dynstr). \n");
    INFO("  Y  : Symbol tables (.dynsym/.symtab). \n");
    INFO("  R  : Relocation tables (.rel.* / .rela.*). \n");
    INFO("  h  : Hash tables (DT_HASH / DT_GNU_HASH). \n");
    INFO("  -  : Unclassified/padding bytes (not claimed by known regions). \n");
    INFO(" Legend (OVERLAP row): \n");
    INFO("  '.' : byte is owned by 0 or 1 region. \n");
    INFO("  '+' : byte is owned by 2+ regions (NORMAL in ELF due to dual views and header-in-segment layout). \n\n");

    for (size_t off = 0; off < ctx->sz; off += width)
    {
        size_t rem = (ctx->sz - off < width) ? (ctx->sz - off) : width;

        // 1) Hex bytes
        INFO("%08zx  ", off);
        for (size_t j = 0; j < rem; j++)
            INFO("%02x ", ctx->buf[off + j]);
        for (size_t j = rem; j < width; j++)
            INFO("   ");

        // 2) ASCII
        INFO(" ");
        for (size_t j = 0; j < rem; j++)
        {
            uint8_t c = ctx->buf[off + j];
            INFO("%c", (c >= 32 && c <= 126) ? c : '.');
        }
        for (size_t j = rem; j < width; j++)
            INFO(" ");
        INFO("\n");

        // 3) PRIMARY class row
        INFO("         Primary: ");
        for (size_t j = 0; j < rem; j++)
        {
            int cnt = 0;
            ClassCode primary = classify_primary_byte(r, off + j, NULL, 0, &cnt);
            INFO("%c ", (char)primary);
        }
        INFO("\n");

        // 4) OVERLAP marker row
        INFO("         Overlap: ");
        for (size_t j = 0; j < rem; j++)
        {
            int cnt = 0;
            (void)classify_primary_byte(r, off + j, NULL, 0, &cnt);
            INFO("%c ", overlap_marker(cnt));
        }
        INFO("\n");
    }

    INFO("== End of map ==\n");
}

// ----------------------------- Hex dump helpers -----------------------------
static void print_per_byte_significance_le(size_t off, size_t size)
{
    for (size_t i = 0; i < size; i++)
    {
        size_t bit_lo = i * 8, bit_hi = i * 8 + 7;
        INFO("    byte[%zu] @ file+0x%08zx -> bits %2zu..%2zu (LSB first)\n", i, off + i, bit_lo, bit_hi);
    }
}

static void print_hex_span(const uint8_t *buf, size_t off, size_t size)
{
    INFO("    Raw bytes : file+0x%08zx..0x%08zx (%zu bytes): ", off, off + size - 1, size);
    for (size_t i = 0; i < size; i++)
        INFO("%02x", buf[off + i]);
    INFO("\n");
}

static void print_summary_uN(const uint8_t *buf, size_t off, size_t size, const char *label)
{
    if (size == 2)
    {
        uint16_t v = u16_le(buf, off);
        INFO("    Summary   : %-12s = 0x%04x (%u)\n", label, v, v);
    }
    else if (size == 4)
    {
        uint32_t v = u32_le(buf, off);
        INFO("    Summary   : %-12s = 0x%08x (%u)\n", label, v, v);
    }
    else if (size == 8)
    {
        uint64_t v = u64_le(buf, off);
        INFO("    Summary   : %-12s = 0x%016" PRIx64 " (%" PRIu64 ")\n", label, v, v);
    }
    else
    {
        INFO("    Summary   : %-12s (size=%zu)\n", label, size);
    }
}

static void print_about_lines(const char *label, const char *desc)
{
    INFO("    About %-10s:\n", label);
    if (!desc)
    {
        INFO("      (no description)\n");
        return;
    }
    const char *p = desc;
    while (*p)
    {
        const char *dot = strchr(p, '.');
        if (!dot)
        {
            INFO("      %s\n", p);
            break;
        }
        size_t n = (size_t)(dot - p + 1);
        char line[512];
        if (n >= sizeof(line))
            n = sizeof(line) - 1;
        memcpy(line, p, n);
        line[n] = 0;
        INFO("      %s\n", line);
        p = dot + 1;
        while (*p == ' ')
            p++;
    }
}

static void explain_field_common(const uint8_t *b, size_t off, size_t size, const char *label, const char *desc)
{
    // This function is intentionally verbose: it is meant to be read like a tutorial.
    // We keep the original logic (summary + raw bytes + per-byte bit significance),
    // and then add additional interpretation text so a reader can understand "why".

    INFO("\n[EXPLAIN] Field '%s'\n", label);
    INFO("  Location : file+0x%08zx .. file+0x%08zx  (size=%zu bytes)\n", off, off + (size ? size - 1 : 0), size);
    INFO("  Endian   : little-endian (byte[0] is the least-significant byte)\n");

    // Numeric decode (when size is 2/4/8). This is what the loader/tools would read.
    print_summary_uN(b, off, size, label);

    // Raw bytes and per-byte significance.
    print_hex_span(b, off, size);
    print_per_byte_significance_le(off, size);

    // High-level role hints based on common naming conventions.
    // Note: This is descriptive text only; it does not change parsing behavior.
    if (label && !strncmp(label, "e_", 2))
    {
        INFO("  Role     : ELF Header (Ehdr) field. The ELF header anchors the file: it tells where PHDR/SHDR tables are and where execution begins.\n");
        if (!strcmp(label, "e_phoff"))
            INFO("  Hint     : e_phoff points to the Program Header Table (PHDR). The OS loader uses PHDR entries (segments) to map the program into memory.\n");
        if (!strcmp(label, "e_shoff"))
            INFO("  Hint     : e_shoff points to the Section Header Table (SHDR). Tools (readelf/objdump/debuggers) use SHDR; the kernel loader usually does not need it for mapping.\n");
        if (!strcmp(label, "e_entry"))
            INFO("  Hint     : e_entry is the virtual address where execution begins (initial instruction pointer). For dynamically-linked programs, control typically goes to the interpreter first, then to entry.\n");
        if (!strcmp(label, "e_phnum") || !strcmp(label, "e_phentsize"))
            INFO("  Hint     : e_phnum/e_phentsize define PHDR table length: total_bytes = e_phnum * e_phentsize.\n");
        if (!strcmp(label, "e_shnum") || !strcmp(label, "e_shentsize"))
            INFO("  Hint     : e_shnum/e_shentsize define SHDR table length: total_bytes = e_shnum * e_shentsize.\n");
    }
    else if (label && !strncmp(label, "p_", 2))
    {
        INFO("  Role     : Program Header (Phdr) field. Program headers describe SEGMENTS (runtime view). They drive mapping: PT_LOAD segments become memory mappings.\n");
        if (!strcmp(label, "p_type"))
            INFO("  Hint     : p_type selects segment meaning. PT_LOAD = loadable bytes; PT_INTERP = interpreter path; PT_DYNAMIC = dynamic linking metadata; etc.\n");
        if (!strcmp(label, "p_offset"))
            INFO("  Hint     : p_offset is the file offset of the first byte of this segment. Together with p_filesz it defines the on-disk slice.\n");
        if (!strcmp(label, "p_vaddr"))
            INFO("  Hint     : p_vaddr is the target virtual address for this segment when mapped. The loader maps file bytes starting at p_offset to memory at p_vaddr.\n");
        if (!strcmp(label, "p_filesz"))
            INFO("  Hint     : p_filesz is how many bytes are present in the file for this segment.\n");
        if (!strcmp(label, "p_memsz"))
            INFO("  Hint     : p_memsz is how many bytes the segment occupies in memory. If p_memsz > p_filesz, the tail is zero-filled (BSS).\n");
        if (!strcmp(label, "p_align"))
            INFO("  Hint     : p_align is the alignment requirement. Typical invariant: (p_vaddr - p_offset) %% p_align == 0, enabling efficient mmap-style loading.\n");
    }
    else if (label && !strncmp(label, "sh_", 3))
    {
        INFO("  Role     : Section Header (Shdr) field. Section headers describe SECTIONS (tooling/linker view).\n");
        if (!strcmp(label, "sh_offset"))
            INFO("  Hint     : sh_offset is the file offset where this section's bytes reside (if not SHT_NOBITS).\n");
        if (!strcmp(label, "sh_size"))
            INFO("  Hint     : sh_size is the section size. For SHT_NOBITS (e.g., .bss), sh_size exists but no file bytes are stored.\n");
        if (!strcmp(label, "sh_addr"))
            INFO("  Hint     : sh_addr is the virtual address if the section is allocated in memory (SHF_ALLOC).\n");
        if (!strcmp(label, "sh_link") || !strcmp(label, "sh_info"))
            INFO("  Hint     : sh_link/sh_info are type-specific cross-references (e.g., symtab links to its string table).\n");
    }

    // Original description paragraph (expanded by caller per field).
    print_about_lines(label, desc);

    // A final learning note about overlaps:
    INFO("  Note     : A byte range can be part of multiple views (EHDR/PHDR/SHDR/segments/sections). Overlap in the map is usually normal in ELF.\n");
    INFO("\n");
}

static void hexdump_full_with_class(const Ctx *ctx, const Regions *r)
{
    if (!ctx->full_hexdump)
        return;

    size_t width = ctx->line_bytes ? ctx->line_bytes : 16;

    INFO("\n== FULL FILE HEXDUMP (with classification) ==\n");
    INFO("Format: offset  hex-bytes  ascii  primary-class  overlap\n");
    INFO("Note: primary-class shows the most informative owner; overlap marks '+' where bytes belong to multiple regions.\n");

    for (size_t off = 0; off < ctx->sz; off += width)
    {
        size_t rem = (ctx->sz - off < width) ? (ctx->sz - off) : width;

        // offset + hex
        INFO("%08zx  ", off);
        for (size_t j = 0; j < rem; j++)
            INFO("%02x ", ctx->buf[off + j]);
        for (size_t j = rem; j < width; j++)
            INFO("   ");

        // ascii
        INFO(" ");
        for (size_t j = 0; j < rem; j++)
        {
            uint8_t c = ctx->buf[off + j];
            INFO("%c", (c >= 32 && c <= 126) ? c : '.');
        }
        for (size_t j = rem; j < width; j++)
            INFO(" ");

        // primary class string
        INFO("  ");
        for (size_t j = 0; j < rem; j++)
        {
            int cnt = 0;
            ClassCode primary = classify_primary_byte(r, off + j, NULL, 0, &cnt);
            INFO("%c", (char)primary);
        }

        // overlap string
        INFO("  ");
        for (size_t j = 0; j < rem; j++)
        {
            int cnt = 0;
            (void)classify_primary_byte(r, off + j, NULL, 0, &cnt);
            INFO("%c", overlap_marker(cnt));
        }

        INFO("\n");
    }

    INFO("== End full hexdump ==\n");
}

// ----------------------------- VMA -> file offset translation (loader-style) -----------------------------
typedef struct
{
    uint64_t vaddr;
    uint64_t memsz;
    uint64_t offset;
    uint64_t filesz;
    uint32_t flags;
    uint64_t align;
    uint32_t type;
} Seg64;

typedef struct
{
    uint32_t vaddr;
    uint32_t memsz;
    uint32_t offset;
    uint32_t filesz;
    uint32_t flags;
    uint32_t align;
    uint32_t type;
} Seg32;

static int vma_to_file_off64(const Seg64 *segs, size_t n, uint64_t vma, uint64_t *out_off, size_t *out_segidx)
{
    for (size_t i = 0; i < n; i++)
    {

        if (segs[i].type != PT_LOAD && segs[i].type != PT_DYNAMIC && segs[i].type != PT_INTERP && segs[i].type != PT_NOTE && segs[i].type != PT_GNU_EH_FRAME)
        {
            // still possible mapping via LOAD only typically
        }
        uint64_t s = segs[i].vaddr, e = segs[i].vaddr + segs[i].memsz;
        if (vma >= s && vma < e)
        {
            uint64_t delta = vma - segs[i].vaddr;
            *out_off = segs[i].offset + delta;
            if (out_segidx)
                *out_segidx = i;
            return 0;
        }
    }
    return -1;
}

static int vma_to_file_off32(const Seg32 *segs, size_t n, uint32_t vma, uint32_t *out_off, size_t *out_segidx)
{
    for (size_t i = 0; i < n; i++)
    {
        uint32_t s = segs[i].vaddr, e = segs[i].vaddr + segs[i].memsz;
        if (vma >= s && vma < e)
        {
            uint32_t delta = vma - segs[i].vaddr;
            *out_off = segs[i].offset + delta;
            if (out_segidx)
                *out_segidx = i;
            return 0;
        }
    }
    return -1;
}

static void simulate_loader_map64(const Elf64_Ehdr *eh, const Seg64 *segs, size_t n)
{
    INFO("\n== Loader-style mapping simulation (ELF64, NO mmap/exec) ==\n");
    INFO("Entry point: 0x%016" PRIx64 "\n", (uint64_t)eh->e_entry);
    for (size_t i = 0; i < n; i++)
    {
        char f[8];
        ph_flags_str(segs[i].flags, f);
        INFO("LOADSIM[%zu]: type=%s off=0x%016" PRIx64 " filesz=0x%016" PRIx64 " memsz=0x%016" PRIx64 " vaddr=0x%016" PRIx64 " align=0x%016" PRIx64 " flags=%s\n",
             i, ph_type_name(segs[i].type), segs[i].offset, segs[i].filesz, segs[i].memsz, segs[i].vaddr, segs[i].align, f);
        if (segs[i].memsz > segs[i].filesz)
        {
            INFO("  -> BSS/zero-fill: memsz-filesz = 0x%016" PRIx64 " bytes\n", segs[i].memsz - segs[i].filesz);
        }
        // page-style alignment insight (not assuming 4096, just using p_align)
        if (segs[i].align)
        {
            uint64_t v_aligned = (segs[i].vaddr / segs[i].align) * segs[i].align;
            uint64_t o_aligned = (segs[i].offset / segs[i].align) * segs[i].align;
            INFO("  -> Align check: floor(vaddr/align)*align = 0x%016" PRIx64 ", floor(off/align)*align = 0x%016" PRIx64 "\n", v_aligned, o_aligned);
            INFO("  -> Constraint (typical): (vaddr - offset) %% align == 0 ; here (vaddr-off)%%align = 0x%" PRIx64 "\n", (segs[i].vaddr - segs[i].offset) % segs[i].align);
        }
        // entry containment
        if (eh->e_entry >= segs[i].vaddr && eh->e_entry < segs[i].vaddr + segs[i].memsz)
        {
            INFO("  -> Entry point is inside this segment. entry_delta=0x%016" PRIx64 "\n", eh->e_entry - segs[i].vaddr);
        }
    }
}

static void simulate_loader_map32(const Elf32_Ehdr *eh, const Seg32 *segs, size_t n)
{
    INFO("\n== Loader-style mapping simulation (ELF32, NO mmap/exec) ==\n");
    INFO("Entry point: 0x%08x\n", eh->e_entry);
    for (size_t i = 0; i < n; i++)
    {
        char f[8];
        ph_flags_str(segs[i].flags, f);
        INFO("LOADSIM[%zu]: type=%s off=0x%08x filesz=0x%08x memsz=0x%08x vaddr=0x%08x align=0x%08x flags=%s\n",
             i, ph_type_name(segs[i].type), segs[i].offset, segs[i].filesz, segs[i].memsz, segs[i].vaddr, segs[i].align, f);
        if (segs[i].memsz > segs[i].filesz)
        {
            INFO("  -> BSS/zero-fill: memsz-filesz = 0x%08x bytes\n", segs[i].memsz - segs[i].filesz);
        }
        if (segs[i].align)
        {
            uint32_t v_aligned = (segs[i].vaddr / segs[i].align) * segs[i].align;
            uint32_t o_aligned = (segs[i].offset / segs[i].align) * segs[i].align;
            INFO("  -> Align check: floor(vaddr/align)*align = 0x%08x, floor(off/align)*align = 0x%08x\n", v_aligned, o_aligned);
            INFO("  -> Constraint (vaddr-off)%%align = 0x%08x\n", (segs[i].vaddr - segs[i].offset) % segs[i].align);
        }
        if (eh->e_entry >= segs[i].vaddr && eh->e_entry < segs[i].vaddr + segs[i].memsz)
        {
            INFO("  -> Entry point is inside this segment. entry_delta=0x%08x\n", eh->e_entry - segs[i].vaddr);
        }
    }
}

// ----------------------------- Stitching: Sections inside Segments -----------------------------
static void stitch_sections_into_segments64(const Elf64_Shdr *shdrs, size_t shnum, const char *shstr,
                                            size_t shstr_sz, const Seg64 *segs, size_t segn)
{
    INFO("\n== Stitching report (ELF64): Sections ↔ PT_LOAD segments ==\n");
    for (size_t si = 0; si < shnum; si++)
    {
        const Elf64_Shdr *sh = &shdrs[si];
        const char *nm = "(noname)";
        if (shstr && sh->sh_name < shstr_sz)
            nm = shstr + sh->sh_name;
        if (!(sh->sh_flags & SHF_ALLOC))
        {
            TRACE("SECT[%zu] '%s' not ALLOC (tooling-only); may not map into memory.\n", si, nm);
            continue;
        }
        uint64_t s = sh->sh_addr;
        uint64_t e = sh->sh_addr + sh->sh_size;
        int hits = 0;
        for (size_t pi = 0; pi < segn; pi++)
        {
            if (segs[pi].type != PT_LOAD)
                continue;
            uint64_t ps = segs[pi].vaddr;
            uint64_t pe = segs[pi].vaddr + segs[pi].memsz;
            if (e > ps && s < pe)
            {
                hits++;
                INFO("SECT[%zu] '%s' [0x%016" PRIx64 "..0x%016" PRIx64 ") overlaps PT_LOAD[%zu] [0x%016" PRIx64 "..0x%016" PRIx64 ")\n",
                     si, nm, s, e, pi, ps, pe);
                if (s >= ps && e <= pe)
                    INFO("  -> Fully contained in this PT_LOAD.\n");
                else
                    INFO("  -> PARTIAL overlap (unusual): section spans outside PT_LOAD.\n");
            }
        }
        if (hits == 0)
        {
            WARN("SECT[%zu] '%s' is ALLOC but not covered by any PT_LOAD (possible odd/stripped/bad ELF).\n", si, nm);
        }
    }

    INFO("\n== Reverse stitching (ELF64): PT_LOAD contains which sections ==\n");
    for (size_t pi = 0; pi < segn; pi++)
    {
        if (segs[pi].type != PT_LOAD)
            continue;
        uint64_t ps = segs[pi].vaddr;
        uint64_t pe = segs[pi].vaddr + segs[pi].memsz;
        INFO("PT_LOAD[%zu] [0x%016" PRIx64 "..0x%016" PRIx64 ") contains:\n", pi, ps, pe);
        int any = 0;
        for (size_t si = 0; si < shnum; si++)
        {
            const Elf64_Shdr *sh = &shdrs[si];
            if (!(sh->sh_flags & SHF_ALLOC))
                continue;
            uint64_t s = sh->sh_addr;
            uint64_t e = sh->sh_addr + sh->sh_size;
            if (e > ps && s < pe)
            {
                any = 1;
                const char *nm = "(noname)";
                if (shstr && sh->sh_name < shstr_sz)
                    nm = shstr + sh->sh_name;
                INFO("  - SECT[%zu] '%s' [0x%016" PRIx64 "..0x%016" PRIx64 ")\n", si, nm, s, e);
            }
        }
        if (!any)
            INFO("  (no ALLOC sections overlap this PT_LOAD)\n");
    }
}

static void stitch_sections_into_segments32(const Elf32_Shdr *shdrs, size_t shnum, const char *shstr,
                                            size_t shstr_sz, const Seg32 *segs, size_t segn)
{
    INFO("\n== Stitching report (ELF32): Sections ↔ PT_LOAD segments ==\n");
    for (size_t si = 0; si < shnum; si++)
    {
        const Elf32_Shdr *sh = &shdrs[si];
        const char *nm = "(noname)";
        if (shstr && sh->sh_name < shstr_sz)
            nm = shstr + sh->sh_name;
        if (!(sh->sh_flags & SHF_ALLOC))
        {
            TRACE("SECT[%zu] '%s' not ALLOC; tooling-only.\n", si, nm);
            continue;
        }
        uint32_t s = sh->sh_addr, e = sh->sh_addr + sh->sh_size;
        int hits = 0;
        for (size_t pi = 0; pi < segn; pi++)
        {
            if (segs[pi].type != PT_LOAD)
                continue;
            uint32_t ps = segs[pi].vaddr, pe = segs[pi].vaddr + segs[pi].memsz;
            if (e > ps && s < pe)
            {
                hits++;
                INFO("SECT[%zu] '%s' [0x%08x..0x%08x) overlaps PT_LOAD[%zu] [0x%08x..0x%08x)\n",
                     si, nm, s, e, pi, ps, pe);
                if (s >= ps && e <= pe)
                    INFO("  -> Fully contained.\n");
                else
                    INFO("  -> PARTIAL overlap (unusual).\n");
            }
        }
        if (hits == 0)
            WARN("SECT[%zu] '%s' ALLOC but not covered by any PT_LOAD.\n", si, nm);
    }
}

// ----------------------------- Dynamic parsing, symbols, relocs, hashes -----------------------------
static const char *safe_str_at(const uint8_t *base, size_t file_sz, size_t off)
{
    if (off >= file_sz)
        return NULL;
    const char *s = (const char *)(base + off);
    // ensure NUL within bounds (avoid runaway prints)
    for (size_t i = off; i < file_sz; i++)
        if (base[i] == 0)
            return s;
    return NULL;
}

static void dump_interp(const uint8_t *buf, size_t sz, size_t off, size_t filesz)
{
    INFO("\n== PT_INTERP (interpreter path) ==\n");
    if (off + filesz > sz)
    {
        WARN("PT_INTERP exceeds file\n");
        return;
    }
    const char *s = safe_str_at(buf, sz, off);
    if (!s)
    {
        WARN("PT_INTERP string not NUL-terminated within file\n");
        return;
    }
    INFO("Interpreter: '%s' (file+0x%zx)\n", s, off);
}

static void dump_sysv_hash64(const uint8_t *buf, size_t sz, size_t off, Regions *regions)
{
    if (off + 8 > sz)
    {
        WARN("SYSV hash table truncated\n");
        return;
    }
    uint32_t nbucket = u32_le(buf, off);
    uint32_t nchain = u32_le(buf, off + 4);
    INFO("\n== SYSV .hash (DT_HASH) ==\n");
    INFO("nbucket=%u nchain=%u @ file+0x%zx\n", nbucket, nchain, off);
    size_t need = 8 + (size_t)nbucket * 4 + (size_t)nchain * 4;
    if (off + need > sz)
    {
        WARN("SYSV hash exceeds file (need %zu bytes)\n", need);
        return;
    }
    regions_push(regions, off, off + need - 1, CLASS_HASH, "SYSV_HASH");
    const uint8_t *p = buf + off + 8;
    INFO("Buckets (first up to 32):\n");
    for (uint32_t i = 0; i < nbucket && i < 32; i++)
    {
        uint32_t v = u32_le(p, (size_t)i * 4);
        INFO("  bucket[%u]=%u\n", i, v);
    }
    const uint8_t *c = p + (size_t)nbucket * 4;
    INFO("Chains (first up to 32):\n");
    for (uint32_t i = 0; i < nchain && i < 32; i++)
    {
        uint32_t v = u32_le(c, (size_t)i * 4);
        INFO("  chain[%u]=%u\n", i, v);
    }
    if (nbucket > 32 || nchain > 32)
        INFO("(truncated display; use -vvv to extend later if needed)\n");
}

static void dump_gnu_hash64(const uint8_t *buf, size_t sz, size_t off, Regions *regions)
{
    // GNU hash header: nbuckets, symoffset, bloom_size, bloom_shift, then bloom[bloom_size], buckets[nbuckets], chain[]
    if (off + 16 > sz)
    {
        WARN("GNU hash table truncated\n");
        return;
    }
    uint32_t nbuckets = u32_le(buf, off);
    uint32_t symoffset = u32_le(buf, off + 4);
    uint32_t bloom_size = u32_le(buf, off + 8);
    uint32_t bloom_shift = u32_le(buf, off + 12);
    INFO("\n== GNU .gnu.hash (DT_GNU_HASH) ==\n");
    INFO("nbuckets=%u symoffset=%u bloom_size=%u bloom_shift=%u @ file+0x%zx\n", nbuckets, symoffset, bloom_size, bloom_shift, off);

    size_t pos = off + 16;
    size_t bloom_bytes = (size_t)bloom_size * 8; // 64-bit bloom words on 64-bit objects
    if (pos + bloom_bytes > sz)
    {
        WARN("GNU hash bloom exceeds file\n");
        return;
    }
    pos += bloom_bytes;
    size_t buckets_bytes = (size_t)nbuckets * 4;
    if (pos + buckets_bytes > sz)
    {
        WARN("GNU hash buckets exceeds file\n");
        return;
    }
    pos += buckets_bytes;
    // chain length not encoded; bounded by file end
    size_t end = sz - 1;
    regions_push(regions, off, end, CLASS_HASH, "GNU_HASH");
    INFO("Bloom filter bytes=%zu, buckets bytes=%zu, chains start @ file+0x%zx (till EOF/next region)\n", bloom_bytes, buckets_bytes, off + 16 + bloom_bytes + buckets_bytes);
    INFO("(Detailed chain decoding requires dynsym size; we will correlate when dynsym available.)\n");
}

// Dump symbols from a section header symbol table (SYMTAB or DYNSYM)
static void dump_symtab64(const uint8_t *buf, size_t sz, const Elf64_Shdr *shdrs, size_t shnum,
                          size_t sym_sec_idx, const char *shstr, size_t shstr_sz, Regions *regions)
{
    const Elf64_Shdr *symsh = &shdrs[sym_sec_idx];
    const char *symname = "(symtab)";
    if (shstr && symsh->sh_name < shstr_sz)
        symname = shstr + symsh->sh_name;
    if (symsh->sh_entsize == 0)
    {
        WARN("%s entsize=0, can't iterate\n", symname);
        return;
    }
    if (symsh->sh_offset + symsh->sh_size > sz)
    {
        WARN("%s exceeds file\n", symname);
        return;
    }
    size_t count = (size_t)(symsh->sh_size / symsh->sh_entsize);
    if (symsh->sh_link >= shnum)
    {
        WARN("%s sh_link=%u invalid (string table missing)\n", symname, symsh->sh_link);
        return;
    }
    const Elf64_Shdr *strsh = &shdrs[symsh->sh_link];
    if (strsh->sh_offset + strsh->sh_size > sz)
    {
        WARN("%s linked strtab exceeds file\n", symname);
        return;
    }
    const char *strtab = (const char *)(buf + (size_t)strsh->sh_offset);
    size_t strsz = (size_t)strsh->sh_size;

    INFO("\n== Symbols: %s (%zu entries) ==\n", symname, count);
    regions_push(regions, (size_t)symsh->sh_offset, (size_t)(symsh->sh_offset + symsh->sh_size - 1), CLASS_SYM, symname);

    for (size_t i = 0; i < count; i++)
    {
        size_t off = (size_t)symsh->sh_offset + i * (size_t)symsh->sh_entsize;
        if (off + sizeof(Elf64_Sym) > sz)
            break;
        Elf64_Sym s;
        memcpy(&s, buf + off, sizeof(s));
        const char *nm = (s.st_name < strsz) ? (strtab + s.st_name) : "(bad-name-off)";
        uint8_t bind = (uint8_t)(s.st_info >> 4);
        uint8_t type = (uint8_t)(s.st_info & 0x0f);
        INFO("SYM[%zu]: name='%s' name_off=%u value=0x%016" PRIx64 " size=%" PRIu64 " shndx=%u bind=%u type=%u other=0x%02x\n",
             i, nm, s.st_name, (uint64_t)s.st_value, (uint64_t)s.st_size, s.st_shndx, bind, type, s.st_other);
        if (g_level >= L_TRACE)
        {
            INFO("  Raw @ file+0x%zx: ", off);
            for (size_t k = 0; k < sizeof(Elf64_Sym); k++)
                INFO("%02x", buf[off + k]);
            INFO("\n");
        }
    }
}

static void dump_symtab32(const uint8_t *buf, size_t sz, const Elf32_Shdr *shdrs, size_t shnum,
                          size_t sym_sec_idx, const char *shstr, size_t shstr_sz, Regions *regions)
{
    const Elf32_Shdr *symsh = &shdrs[sym_sec_idx];
    const char *symname = "(symtab)";
    if (shstr && symsh->sh_name < shstr_sz)
        symname = shstr + symsh->sh_name;
    if (symsh->sh_entsize == 0)
    {
        WARN("%s entsize=0\n", symname);
        return;
    }
    if ((size_t)symsh->sh_offset + (size_t)symsh->sh_size > sz)
    {
        WARN("%s exceeds file\n", symname);
        return;
    }
    size_t count = (size_t)(symsh->sh_size / symsh->sh_entsize);
    if (symsh->sh_link >= shnum)
    {
        WARN("%s sh_link invalid\n", symname);
        return;
    }
    const Elf32_Shdr *strsh = &shdrs[symsh->sh_link];
    if ((size_t)strsh->sh_offset + (size_t)strsh->sh_size > sz)
    {
        WARN("%s strtab exceeds file\n", symname);
        return;
    }
    const char *strtab = (const char *)(buf + (size_t)strsh->sh_offset);
    size_t strsz = (size_t)strsh->sh_size;

    INFO("\n== Symbols: %s (%zu entries) ==\n", symname, count);
    regions_push(regions, (size_t)symsh->sh_offset, (size_t)((size_t)symsh->sh_offset + (size_t)symsh->sh_size - 1), CLASS_SYM, symname);

    for (size_t i = 0; i < count; i++)
    {
        size_t off = (size_t)symsh->sh_offset + i * (size_t)symsh->sh_entsize;
        if (off + sizeof(Elf32_Sym) > sz)
            break;
        Elf32_Sym s;
        memcpy(&s, buf + off, sizeof(s));
        const char *nm = (s.st_name < strsz) ? (strtab + s.st_name) : "(bad-name-off)";
        uint8_t bind = (uint8_t)(s.st_info >> 4);
        uint8_t type = (uint8_t)(s.st_info & 0x0f);
        INFO("SYM[%zu]: name='%s' name_off=%u value=0x%08x size=%u shndx=%u bind=%u type=%u other=0x%02x\n",
             i, nm, s.st_name, s.st_value, s.st_size, s.st_shndx, bind, type, s.st_other);
        if (g_level >= L_TRACE)
        {
            INFO("  Raw @ file+0x%zx: ", off);
            for (size_t k = 0; k < sizeof(Elf32_Sym); k++)
                INFO("%02x", buf[off + k]);
            INFO("\n");
        }
    }
}

static void dump_relocs64(const uint8_t *buf, size_t sz, const Elf64_Shdr *shdrs, size_t shnum,
                          size_t rel_sec_idx, const char *shstr, size_t shstr_sz, Regions *regions)
{
    (void)shnum;

    const Elf64_Shdr *rsh = &shdrs[rel_sec_idx];
    const char *rname = "(reloc)";
    if (shstr && rsh->sh_name < shstr_sz)
        rname = shstr + rsh->sh_name;
    if (rsh->sh_entsize == 0)
    {
        WARN("%s entsize=0\n", rname);
        return;
    }
    if (rsh->sh_offset + rsh->sh_size > sz)
    {
        WARN("%s exceeds file\n", rname);
        return;
    }
    size_t count = (size_t)(rsh->sh_size / rsh->sh_entsize);

    INFO("\n== Relocations: %s (%zu entries, type=%s) ==\n", rname, count, sh_type_name(rsh->sh_type));
    regions_push(regions, (size_t)rsh->sh_offset, (size_t)(rsh->sh_offset + rsh->sh_size - 1), CLASS_REL, rname);

    for (size_t i = 0; i < count; i++)
    {
        size_t off = (size_t)rsh->sh_offset + i * (size_t)rsh->sh_entsize;
        if (rsh->sh_type == SHT_RELA)
        {
            if (off + sizeof(Elf64_Rela) > sz)
                break;
            Elf64_Rela rr;
            memcpy(&rr, buf + off, sizeof(rr));
            uint32_t type = (uint32_t)(rr.r_info & 0xffffffffu);
            uint32_t sym = (uint32_t)(rr.r_info >> 32);
            INFO("RELA[%zu]: r_offset=0x%016" PRIx64 " r_info=0x%016" PRIx64 " (sym=%u type=%u) addend=%" PRId64 "\n",
                 i, rr.r_offset, rr.r_info, sym, type, rr.r_addend);
        }
        else if (rsh->sh_type == SHT_REL)
        {
            if (off + sizeof(Elf64_Rel) > sz)
                break;
            Elf64_Rel rr;
            memcpy(&rr, buf + off, sizeof(rr));
            uint32_t type = (uint32_t)(rr.r_info & 0xffffffffu);
            uint32_t sym = (uint32_t)(rr.r_info >> 32);
            INFO("REL [%zu]: r_offset=0x%016" PRIx64 " r_info=0x%016" PRIx64 " (sym=%u type=%u)\n",
                 i, rr.r_offset, rr.r_info, sym, type);
        }
        else
        {
            WARN("Unsupported relocation section type %u\n", rsh->sh_type);
            break;
        }
        if (g_level >= L_TRACE)
        {
            INFO("  Raw @ file+0x%zx: ", off);
            size_t n = (rsh->sh_type == SHT_RELA) ? sizeof(Elf64_Rela) : sizeof(Elf64_Rel);
            for (size_t k = 0; k < n; k++)
                INFO("%02x", buf[off + k]);
            INFO("\n");
        }
    }
}

static void dump_relocs32(const uint8_t *buf, size_t sz, const Elf32_Shdr *shdrs, size_t shnum,
                          size_t rel_sec_idx, const char *shstr, size_t shstr_sz, Regions *regions)
{
    (void)shnum;
    const Elf32_Shdr *rsh = &shdrs[rel_sec_idx];
    const char *rname = "(reloc)";
    if (shstr && rsh->sh_name < shstr_sz)
        rname = shstr + rsh->sh_name;
    if (rsh->sh_entsize == 0)
    {
        WARN("%s entsize=0\n", rname);
        return;
    }
    if ((size_t)rsh->sh_offset + (size_t)rsh->sh_size > sz)
    {
        WARN("%s exceeds file\n", rname);
        return;
    }
    size_t count = (size_t)(rsh->sh_size / rsh->sh_entsize);

    INFO("\n== Relocations: %s (%zu entries, type=%s) ==\n", rname, count, sh_type_name(rsh->sh_type));
    regions_push(regions, (size_t)rsh->sh_offset, (size_t)((size_t)rsh->sh_offset + (size_t)rsh->sh_size - 1), CLASS_REL, rname);

    for (size_t i = 0; i < count; i++)
    {
        size_t off = (size_t)rsh->sh_offset + i * (size_t)rsh->sh_entsize;
        if (rsh->sh_type == SHT_RELA)
        {
            if (off + sizeof(Elf32_Rela) > sz)
                break;
            Elf32_Rela rr;
            memcpy(&rr, buf + off, sizeof(rr));
            uint32_t type = (uint32_t)(rr.r_info & 0xffu);
            uint32_t sym = (uint32_t)(rr.r_info >> 8);
            INFO("RELA[%zu]: r_offset=0x%08x r_info=0x%08x (sym=%u type=%u) addend=%" PRId32 "\n",
                 i, rr.r_offset, rr.r_info, sym, type, rr.r_addend);
        }
        else if (rsh->sh_type == SHT_REL)
        {
            if (off + sizeof(Elf32_Rel) > sz)
                break;
            Elf32_Rel rr;
            memcpy(&rr, buf + off, sizeof(rr));
            uint32_t type = (uint32_t)(rr.r_info & 0xffu);
            uint32_t sym = (uint32_t)(rr.r_info >> 8);
            INFO("REL [%zu]: r_offset=0x%08x r_info=0x%08x (sym=%u type=%u)\n",
                 i, rr.r_offset, rr.r_info, sym, type);
        }
        else
        {
            WARN("Unsupported relocation section type %u\n", rsh->sh_type);
            break;
        }
        if (g_level >= L_TRACE)
        {
            INFO("  Raw @ file+0x%zx: ", off);
            size_t n = (rsh->sh_type == SHT_RELA) ? sizeof(Elf32_Rela) : sizeof(Elf32_Rel);
            for (size_t k = 0; k < n; k++)
                INFO("%02x", buf[off + k]);
            INFO("\n");
        }
    }
}

// Dynamic section parse using PT_DYNAMIC (preferred) or SHT_DYNAMIC; then decode DT_NEEDED etc when possible.
static void dump_dynamic64(const Ctx *ctx, const Seg64 *load_segs, size_t load_n, size_t dyn_file_off, size_t dyn_file_sz, Regions *regions)
{
    INFO("\n== Dynamic table (ELF64) ==\n");
    if (dyn_file_off + dyn_file_sz > ctx->sz)
    {
        WARN("PT_DYNAMIC exceeds file\n");
        return;
    }
    regions_push(regions, dyn_file_off, dyn_file_off + dyn_file_sz - 1, CLASS_DYN, "DYNAMIC_TABLE");

    // First pass: collect key tags
    uint64_t strtab_ptr = 0, symtab_ptr = 0, hash_ptr = 0, gnu_hash_ptr = 0;
    uint64_t strsz = 0, syment = 0;
    uint64_t rela_ptr = 0, relasz = 0, relaent = 0;
    uint64_t rel_ptr = 0, relsz = 0, relent = 0;
    uint64_t jmprel_ptr = 0, pltrelsz = 0, pltrel = 0;

    // Needed offsets list
    uint64_t needed_offs[256];
    size_t needed_n = 0;
    uint64_t soname_off = UINT64_MAX, rpath_off = UINT64_MAX, runpath_off = UINT64_MAX;

    size_t count = dyn_file_sz / sizeof(Elf64_Dyn);
    for (size_t i = 0; i < count; i++)
    {
        size_t off = dyn_file_off + i * sizeof(Elf64_Dyn);
        Elf64_Dyn d;
        memcpy(&d, ctx->buf + off, sizeof(d));
        const char *nm = dyn_tag_name(d.d_tag);
        INFO("DYN[%zu] @file+0x%zx: tag=%" PRId64 " (0x%" PRIx64 ") %s val/ptr=0x%016" PRIx64 "\n",
             i, off, d.d_tag, (uint64_t)d.d_tag, nm ? nm : "", (uint64_t)d.d_val);
        if (ctx->explain && g_level >= L_DEBUG)
        {
            // show bytes and per-byte significance quickly
            print_hex_span(ctx->buf, off, sizeof(Elf64_Dyn));
            if (g_level >= L_TRACE)
                print_per_byte_significance_le(off, sizeof(Elf64_Dyn));
        }
        switch ((uint64_t)d.d_tag)
        {
        case DT_NULL:
            i = count;
            break;
        case DT_STRTAB:
            strtab_ptr = d.d_val;
            break;
        case DT_STRSZ:
            strsz = d.d_val;
            break;
        case DT_SYMTAB:
            symtab_ptr = d.d_val;
            break;
        case DT_SYMENT:
            syment = d.d_val;
            break;
        case DT_HASH:
            hash_ptr = d.d_val;
            break;
        case DT_GNU_HASH:
            gnu_hash_ptr = d.d_val;
            break;
        case DT_RELA:
            rela_ptr = d.d_val;
            break;
        case DT_RELASZ:
            relasz = d.d_val;
            break;
        case DT_RELAENT:
            relaent = d.d_val;
            break;
        case DT_REL:
            rel_ptr = d.d_val;
            break;
        case DT_RELSZ:
            relsz = d.d_val;
            break;
        case DT_RELENT:
            relent = d.d_val;
            break;
        case DT_JMPREL:
            jmprel_ptr = d.d_val;
            break;
        case DT_PLTRELSZ:
            pltrelsz = d.d_val;
            break;
        case DT_PLTREL:
            pltrel = d.d_val;
            break;
        case DT_NEEDED:
            if (needed_n < 256)
                needed_offs[needed_n++] = d.d_val;
            break;
        case DT_SONAME:
            soname_off = d.d_val;
            break;
        case DT_RPATH:
            rpath_off = d.d_val;
            break;
        case DT_RUNPATH:
            runpath_off = d.d_val;
            break;
        default:
            break;
        }
    }

    // Translate important pointers
    uint64_t strtab_off = 0;
    if (strtab_ptr)
    {
        size_t segidx = 0;
        if (vma_to_file_off64(load_segs, load_n, strtab_ptr, &strtab_off, &segidx) == 0)
        {
            INFO("\n[DYNLINK] DT_STRTAB vaddr=0x%016" PRIx64 " -> file+0x%016" PRIx64 " via segment #%zu\n", strtab_ptr, strtab_off, segidx);
        }
        else
        {
            WARN("DT_STRTAB vaddr=0x%016" PRIx64 " not covered by LOAD segments; cannot resolve strings\n", strtab_ptr);
        }
    }

    const char *strtab = NULL;
    if (strtab_ptr && strsz && strtab_off && strtab_off + strsz <= ctx->sz)
    {
        strtab = (const char *)(ctx->buf + (size_t)strtab_off);
        regions_push(regions, (size_t)strtab_off, (size_t)(strtab_off + strsz - 1), CLASS_DYN, ".dynstr(from DT_STRTAB)");
    }

    // Resolve DT_NEEDED etc
    if (strtab)
    {
        INFO("\n[DYNLINK] String table size (DT_STRSZ) = 0x%" PRIx64 "\n", strsz);
        if (soname_off != UINT64_MAX && soname_off < strsz)
            INFO("SONAME  : %s\n", strtab + soname_off);
        if (rpath_off != UINT64_MAX && rpath_off < strsz)
            INFO("RPATH   : %s\n", strtab + rpath_off);
        if (runpath_off != UINT64_MAX && runpath_off < strsz)
            INFO("RUNPATH : %s\n", strtab + runpath_off);
        for (size_t i = 0; i < needed_n; i++)
        {
            if (needed_offs[i] < strsz)
                INFO("NEEDED[%zu]: %s\n", i, strtab + needed_offs[i]);
            else
                WARN("NEEDED[%zu]: name offset 0x%" PRIx64 " out of DT_STRSZ\n", i, needed_offs[i]);
        }
    }

    // Hash tables
    if (hash_ptr)
    {
        uint64_t off = 0;
        size_t segidx = 0;
        if (vma_to_file_off64(load_segs, load_n, hash_ptr, &off, &segidx) == 0)
        {
            INFO("\n[DYNLINK] DT_HASH vaddr=0x%016" PRIx64 " -> file+0x%016" PRIx64 " via segment #%zu\n", hash_ptr, off, segidx);
            dump_sysv_hash64(ctx->buf, ctx->sz, (size_t)off, regions);
        }
        else
            WARN("DT_HASH not mappable\n");
    }
    if (gnu_hash_ptr)
    {
        uint64_t off = 0;
        size_t segidx = 0;
        if (vma_to_file_off64(load_segs, load_n, gnu_hash_ptr, &off, &segidx) == 0)
        {
            INFO("\n[DYNLINK] DT_GNU_HASH vaddr=0x%016" PRIx64 " -> file+0x%016" PRIx64 " via segment #%zu\n", gnu_hash_ptr, off, segidx);
            dump_gnu_hash64(ctx->buf, ctx->sz, (size_t)off, regions);
        }
        else
            WARN("DT_GNU_HASH not mappable\n");
    }

    // Relocations via DT_RELA/REL/JMPREL
    if (rela_ptr && relasz && relaent)
    {
        uint64_t off = 0;
        size_t segidx = 0;
        if (vma_to_file_off64(load_segs, load_n, rela_ptr, &off, &segidx) == 0)
        {
            INFO("\n[DYNLINK] DT_RELA vaddr=0x%016" PRIx64 " -> file+0x%016" PRIx64 " size=0x%" PRIx64 " ent=0x%" PRIx64 "\n", rela_ptr, off, relasz, relaent);
            size_t cnt = (size_t)(relasz / relaent);
            regions_push(regions, (size_t)off, (size_t)(off + relasz - 1), CLASS_REL, "DT_RELA");
            for (size_t i = 0; i < cnt; i++)
            {
                size_t roff = (size_t)off + i * (size_t)relaent;
                if (roff + sizeof(Elf64_Rela) > ctx->sz)
                    break;
                Elf64_Rela rr;
                memcpy(&rr, ctx->buf + roff, sizeof(rr));
                uint32_t type = (uint32_t)(rr.r_info & 0xffffffffu);
                uint32_t sym = (uint32_t)(rr.r_info >> 32);
                INFO("  DT_RELA[%zu]: r_offset=0x%016" PRIx64 " sym=%u type=%u addend=%" PRId64 "\n", i, rr.r_offset, sym, type, rr.r_addend);
            }
        }
        else
            WARN("DT_RELA not mappable\n");
    }
    if (rel_ptr && relsz && relent)
    {
        uint64_t off = 0;
        size_t segidx = 0;
        if (vma_to_file_off64(load_segs, load_n, rel_ptr, &off, &segidx) == 0)
        {
            INFO("\n[DYNLINK] DT_REL vaddr=0x%016" PRIx64 " -> file+0x%016" PRIx64 " size=0x%" PRIx64 " ent=0x%" PRIx64 "\n", rel_ptr, off, relsz, relent);
            size_t cnt = (size_t)(relsz / relent);
            regions_push(regions, (size_t)off, (size_t)(off + relsz - 1), CLASS_REL, "DT_REL");
            for (size_t i = 0; i < cnt; i++)
            {
                size_t roff = (size_t)off + i * (size_t)relent;
                if (roff + sizeof(Elf64_Rel) > ctx->sz)
                    break;
                Elf64_Rel rr;
                memcpy(&rr, ctx->buf + roff, sizeof(rr));
                uint32_t type = (uint32_t)(rr.r_info & 0xffffffffu);
                uint32_t sym = (uint32_t)(rr.r_info >> 32);
                INFO("  DT_REL[%zu]: r_offset=0x%016" PRIx64 " sym=%u type=%u\n", i, rr.r_offset, sym, type);
            }
        }
        else
            WARN("DT_REL not mappable\n");
    }

    if (jmprel_ptr && pltrelsz && pltrel)
    {
        uint64_t off = 0;
        size_t segidx = 0;
        if (vma_to_file_off64(load_segs, load_n, jmprel_ptr, &off, &segidx) == 0)
        {
            INFO("\n[DYNLINK] DT_JMPREL vaddr=0x%016" PRIx64 " -> file+0x%016" PRIx64 " size=0x%" PRIx64 " DT_PLTREL=%" PRIu64 "\n", jmprel_ptr, off, pltrelsz, pltrel);
            regions_push(regions, (size_t)off, (size_t)(off + pltrelsz - 1), CLASS_REL, "DT_JMPREL");
            if (pltrel == DT_RELA)
            {
                size_t cnt = (size_t)(pltrelsz / sizeof(Elf64_Rela));
                for (size_t i = 0; i < cnt; i++)
                {
                    size_t roff = (size_t)off + i * sizeof(Elf64_Rela);
                    if (roff + sizeof(Elf64_Rela) > ctx->sz)
                        break;
                    Elf64_Rela rr;
                    memcpy(&rr, ctx->buf + roff, sizeof(rr));
                    uint32_t type = (uint32_t)(rr.r_info & 0xffffffffu);
                    uint32_t sym = (uint32_t)(rr.r_info >> 32);
                    INFO("  JMPRELA[%zu]: r_offset=0x%016" PRIx64 " sym=%u type=%u addend=%" PRId64 "\n", i, rr.r_offset, sym, type, rr.r_addend);
                }
            }
            else if (pltrel == DT_REL)
            {
                size_t cnt = (size_t)(pltrelsz / sizeof(Elf64_Rel));
                for (size_t i = 0; i < cnt; i++)
                {
                    size_t roff = (size_t)off + i * sizeof(Elf64_Rel);
                    if (roff + sizeof(Elf64_Rel) > ctx->sz)
                        break;
                    Elf64_Rel rr;
                    memcpy(&rr, ctx->buf + roff, sizeof(rr));
                    uint32_t type = (uint32_t)(rr.r_info & 0xffffffffu);
                    uint32_t sym = (uint32_t)(rr.r_info >> 32);
                    INFO("  JMPREL[%zu]: r_offset=0x%016" PRIx64 " sym=%u type=%u\n", i, rr.r_offset, sym, type);
                }
            }
        }
        else
            WARN("DT_JMPREL not mappable\n");
    }

    // Note: We intentionally do not "apply" relocations, only decode and explain.
    if (symtab_ptr)
    {
        uint64_t symoff = 0;
        size_t segidx = 0;
        if (vma_to_file_off64(load_segs, load_n, symtab_ptr, &symoff, &segidx) == 0)
        {
            INFO("\n[DYNLINK] DT_SYMTAB vaddr=0x%016" PRIx64 " -> file+0x%016" PRIx64 " via segment #%zu\n", symtab_ptr, symoff, segidx);
            if (syment)
                INFO("[DYNLINK] DT_SYMENT=0x%" PRIx64 "\n", syment);
        }
    }
}

static void dump_dynamic32(const Ctx *ctx, const Seg32 *load_segs, size_t load_n, size_t dyn_file_off, size_t dyn_file_sz, Regions *regions)
{
    INFO("\n== Dynamic table (ELF32) ==\n");
    if (dyn_file_off + dyn_file_sz > ctx->sz)
    {
        WARN("PT_DYNAMIC exceeds file\n");
        return;
    }
    regions_push(regions, dyn_file_off, dyn_file_off + dyn_file_sz - 1, CLASS_DYN, "DYNAMIC_TABLE");

    uint32_t strtab_ptr = 0, hash_ptr = 0, gnu_hash_ptr = 0;
    uint32_t strsz = 0;
    uint32_t needed_offs[256];
    size_t needed_n = 0;
    uint32_t soname_off = UINT32_MAX, rpath_off = UINT32_MAX, runpath_off = UINT32_MAX;

    size_t count = dyn_file_sz / sizeof(Elf32_Dyn);
    for (size_t i = 0; i < count; i++)
    {
        size_t off = dyn_file_off + i * sizeof(Elf32_Dyn);
        Elf32_Dyn d;
        memcpy(&d, ctx->buf + off, sizeof(d));
        const char *nm = dyn_tag_name(d.d_tag);
        INFO("DYN[%zu] @file+0x%zx: tag=%" PRId32 " (0x%" PRIx32 ") %s val/ptr=0x%08x\n",
             i, off, d.d_tag, (uint32_t)d.d_tag, nm ? nm : "", d.d_val);
        switch ((uint32_t)d.d_tag)
        {
        case DT_NULL:
            i = count;
            break;
        case DT_STRTAB:
            strtab_ptr = d.d_val;
            break;
        case DT_STRSZ:
            strsz = d.d_val;
            break;
        case DT_HASH:
            hash_ptr = d.d_val;
            break;
        case DT_GNU_HASH:
            gnu_hash_ptr = d.d_val;
            break;
        case DT_NEEDED:
            if (needed_n < 256)
                needed_offs[needed_n++] = d.d_val;
            break;
        case DT_SONAME:
            soname_off = d.d_val;
            break;
        case DT_RPATH:
            rpath_off = d.d_val;
            break;
        case DT_RUNPATH:
            runpath_off = d.d_val;
            break;
        default:
            break;
        }
    }

    uint32_t strtab_off = 0;
    if (strtab_ptr)
    {
        size_t segidx = 0;
        if (vma_to_file_off32(load_segs, load_n, strtab_ptr, &strtab_off, &segidx) == 0)
        {
            INFO("\n[DYNLINK] DT_STRTAB vaddr=0x%08x -> file+0x%08x via segment #%zu\n", strtab_ptr, strtab_off, segidx);
        }
        else
            WARN("DT_STRTAB not mappable\n");
    }
    const char *strtab = NULL;
    if (strtab_ptr && strsz && strtab_off && (size_t)strtab_off + (size_t)strsz <= ctx->sz)
    {
        strtab = (const char *)(ctx->buf + (size_t)strtab_off);
        regions_push(regions, (size_t)strtab_off, (size_t)(strtab_off + strsz - 1), CLASS_DYN, ".dynstr(from DT_STRTAB)");
    }
    if (strtab)
    {
        if (soname_off != UINT32_MAX && soname_off < strsz)
            INFO("SONAME  : %s\n", strtab + soname_off);
        if (rpath_off != UINT32_MAX && rpath_off < strsz)
            INFO("RPATH   : %s\n", strtab + rpath_off);
        if (runpath_off != UINT32_MAX && runpath_off < strsz)
            INFO("RUNPATH : %s\n", strtab + runpath_off);
        for (size_t i = 0; i < needed_n; i++)
            if (needed_offs[i] < strsz)
                INFO("NEEDED[%zu]: %s\n", i, strtab + needed_offs[i]);
    }

    if (hash_ptr)
    {
        uint32_t off = 0;
        size_t segidx = 0;
        if (vma_to_file_off32(load_segs, load_n, hash_ptr, &off, &segidx) == 0)
        {
            INFO("\n[DYNLINK] DT_HASH vaddr=0x%08x -> file+0x%08x via segment #%zu\n", hash_ptr, off, segidx);
            // re-use 64 parser since it's u32 array; safe
            dump_sysv_hash64(ctx->buf, ctx->sz, (size_t)off, regions);
        }
    }
    if (gnu_hash_ptr)
    {
        uint32_t off = 0;
        size_t segidx = 0;
        if (vma_to_file_off32(load_segs, load_n, gnu_hash_ptr, &off, &segidx) == 0)
        {
            INFO("\n[DYNLINK] DT_GNU_HASH vaddr=0x%08x -> file+0x%08x via segment #%zu\n", gnu_hash_ptr, off, segidx);
            dump_gnu_hash64(ctx->buf, ctx->sz, (size_t)off, regions);
        }
    }
}

// ----------------------------- Dump segments/sections + artifacts -----------------------------
static void dump_segment_bytes(const Ctx *ctx, size_t idx, const char *kind, const char *tname,
                               uint64_t file_off, uint64_t file_sz, uint64_t vaddr)
{
    if (file_sz == 0)
        return;
    if (file_off + file_sz > ctx->sz)
    {
        WARN("%s[%zu] exceeds file, skip dump\n", kind, idx);
        return;
    }
    if (ctx->write_artifacts)
    {
        char fn[1024];
        snprintf(fn, sizeof(fn), "%s/%s_%02zu_%s_off0x%llx_vaddr0x%llx_size0x%llx.bin",
                 ctx->outdir ? ctx->outdir : ".", kind, idx, tname,
                 (unsigned long long)file_off, (unsigned long long)vaddr, (unsigned long long)file_sz);
        if (write_file(fn, ctx->buf + (size_t)file_off, (size_t)file_sz) == 0)
            INFO("  -> wrote %s\n", fn);
    }
}

static void dump_section_bytes(const Ctx *ctx, size_t idx, const char *name, uint64_t file_off, uint64_t file_sz)
{
    if (file_sz == 0)
        return;
    if (file_off + file_sz > ctx->sz)
    {
        WARN("section[%zu] exceeds file, skip dump\n", idx);
        return;
    }
    if (ctx->write_artifacts)
    {
        char nbuf[256];
        snprintf(nbuf, sizeof(nbuf), "%s", name ? name : "noname");
        sanitize_name(nbuf);
        char fn[1024];
        snprintf(fn, sizeof(fn), "%s/section_%02zu_%s_off0x%llx_size0x%llx.bin",
                 ctx->outdir ? ctx->outdir : ".", idx, nbuf,
                 (unsigned long long)file_off, (unsigned long long)file_sz);
        if (write_file(fn, ctx->buf + (size_t)file_off, (size_t)file_sz) == 0)
            INFO("  -> wrote %s\n", fn);
    }
}

// ----------------------------- Explain EHDR/PHDR/SHDR (ultra verbose) -----------------------------
static void explain_ehdr64(const uint8_t *b, const Elf64_Ehdr *eh)
{
    INFO("\n[EHDR Explain]\n");
    explain_field_common(b, offsetof(Elf64_Ehdr, e_type), sizeof(eh->e_type), "e_type",
                         "Object file type. ET_EXEC executable, ET_DYN shared object, ET_REL relocatable. Loader behavior depends on this.");
    explain_field_common(b, offsetof(Elf64_Ehdr, e_machine), sizeof(eh->e_machine), "e_machine",
                         "Target machine/ISA identifier. Used to reject incompatible binaries.");
    explain_field_common(b, offsetof(Elf64_Ehdr, e_version), sizeof(eh->e_version), "e_version",
                         "ELF format version. Typically EV_CURRENT (1).");
    explain_field_common(b, offsetof(Elf64_Ehdr, e_entry), sizeof(eh->e_entry), "e_entry",
                         "Virtual address of entry point where execution begins (if executable/shared).");
    explain_field_common(b, offsetof(Elf64_Ehdr, e_phoff), sizeof(eh->e_phoff), "e_phoff",
                         "File offset of program header table. Loader uses program headers to map segments.");
    explain_field_common(b, offsetof(Elf64_Ehdr, e_shoff), sizeof(eh->e_shoff), "e_shoff",
                         "File offset of section header table. Tools use sections for symbols/debug; loaders often ignore.");
    explain_field_common(b, offsetof(Elf64_Ehdr, e_flags), sizeof(eh->e_flags), "e_flags",
                         "Processor-specific flags (ABI/features).");
    explain_field_common(b, offsetof(Elf64_Ehdr, e_ehsize), sizeof(eh->e_ehsize), "e_ehsize",
                         "Size of this ELF header in bytes (sanity boundary).");
    explain_field_common(b, offsetof(Elf64_Ehdr, e_phentsize), sizeof(eh->e_phentsize), "e_phentsize",
                         "Size of one program header entry (iteration stride).");
    explain_field_common(b, offsetof(Elf64_Ehdr, e_phnum), sizeof(eh->e_phnum), "e_phnum",
                         "Number of program headers.");
    explain_field_common(b, offsetof(Elf64_Ehdr, e_shentsize), sizeof(eh->e_shentsize), "e_shentsize",
                         "Size of one section header entry.");
    explain_field_common(b, offsetof(Elf64_Ehdr, e_shnum), sizeof(eh->e_shnum), "e_shnum",
                         "Number of section headers.");
    explain_field_common(b, offsetof(Elf64_Ehdr, e_shstrndx), sizeof(eh->e_shstrndx), "e_shstrndx",
                         "Index of .shstrtab (section-name string table).");
}

static void explain_ehdr32(const uint8_t *b, const Elf32_Ehdr *eh)
{
    INFO("\n[EHDR Explain]\n");
    explain_field_common(b, offsetof(Elf32_Ehdr, e_type), sizeof(eh->e_type), "e_type",
                         "Object file type. Influences link/load behavior.");
    explain_field_common(b, offsetof(Elf32_Ehdr, e_machine), sizeof(eh->e_machine), "e_machine",
                         "Target machine/ISA identifier.");
    explain_field_common(b, offsetof(Elf32_Ehdr, e_version), sizeof(eh->e_version), "e_version",
                         "ELF format version.");
    explain_field_common(b, offsetof(Elf32_Ehdr, e_entry), sizeof(eh->e_entry), "e_entry",
                         "Entry point virtual address.");
    explain_field_common(b, offsetof(Elf32_Ehdr, e_phoff), sizeof(eh->e_phoff), "e_phoff",
                         "File offset of program header table.");
    explain_field_common(b, offsetof(Elf32_Ehdr, e_shoff), sizeof(eh->e_shoff), "e_shoff",
                         "File offset of section header table.");
    explain_field_common(b, offsetof(Elf32_Ehdr, e_flags), sizeof(eh->e_flags), "e_flags",
                         "Processor-specific flags.");
    explain_field_common(b, offsetof(Elf32_Ehdr, e_ehsize), sizeof(eh->e_ehsize), "e_ehsize",
                         "ELF header size in bytes.");
    explain_field_common(b, offsetof(Elf32_Ehdr, e_phentsize), sizeof(eh->e_phentsize), "e_phentsize",
                         "Size of each program header entry.");
    explain_field_common(b, offsetof(Elf32_Ehdr, e_phnum), sizeof(eh->e_phnum), "e_phnum",
                         "Number of program headers.");
    explain_field_common(b, offsetof(Elf32_Ehdr, e_shentsize), sizeof(eh->e_shentsize), "e_shentsize",
                         "Size of each section header entry.");
    explain_field_common(b, offsetof(Elf32_Ehdr, e_shnum), sizeof(eh->e_shnum), "e_shnum",
                         "Number of section headers.");
    explain_field_common(b, offsetof(Elf32_Ehdr, e_shstrndx), sizeof(eh->e_shstrndx), "e_shstrndx",
                         "Index of .shstrtab.");
}

static void explain_phdr64(const uint8_t *b, size_t base, const Elf64_Phdr *ph, unsigned idx)
{
    INFO("\n-- PHDR (ELF64) #%u --\n", idx);
    explain_field_common(b, base + offsetof(Elf64_Phdr, p_type), sizeof(ph->p_type), "p_type", "Segment type (PT_*). PT_LOAD maps bytes into memory.");
    explain_field_common(b, base + offsetof(Elf64_Phdr, p_flags), sizeof(ph->p_flags), "p_flags", "Protection flags PF_R/PF_W/PF_X.");
    explain_field_common(b, base + offsetof(Elf64_Phdr, p_offset), sizeof(ph->p_offset), "p_offset", "File offset of segment bytes.");
    explain_field_common(b, base + offsetof(Elf64_Phdr, p_vaddr), sizeof(ph->p_vaddr), "p_vaddr", "Virtual address where segment would map.");
    explain_field_common(b, base + offsetof(Elf64_Phdr, p_paddr), sizeof(ph->p_paddr), "p_paddr", "Physical address (embedded use).");
    explain_field_common(b, base + offsetof(Elf64_Phdr, p_filesz), sizeof(ph->p_filesz), "p_filesz", "Number of bytes from file.");
    explain_field_common(b, base + offsetof(Elf64_Phdr, p_memsz), sizeof(ph->p_memsz), "p_memsz", "Number of bytes in memory; tail may be zero-filled.");
    explain_field_common(b, base + offsetof(Elf64_Phdr, p_align), sizeof(ph->p_align), "p_align", "Alignment requirement.");
}

static void explain_phdr32(const uint8_t *b, size_t base, const Elf32_Phdr *ph, unsigned idx)
{
    INFO("\n-- PHDR (ELF32) #%u --\n", idx);
    explain_field_common(b, base + offsetof(Elf32_Phdr, p_type), sizeof(ph->p_type), "p_type", "Segment type (PT_*).");
    explain_field_common(b, base + offsetof(Elf32_Phdr, p_offset), sizeof(ph->p_offset), "p_offset", "File offset of segment bytes.");
    explain_field_common(b, base + offsetof(Elf32_Phdr, p_vaddr), sizeof(ph->p_vaddr), "p_vaddr", "Virtual address.");
    explain_field_common(b, base + offsetof(Elf32_Phdr, p_paddr), sizeof(ph->p_paddr), "p_paddr", "Physical address.");
    explain_field_common(b, base + offsetof(Elf32_Phdr, p_filesz), sizeof(ph->p_filesz), "p_filesz", "Bytes from file.");
    explain_field_common(b, base + offsetof(Elf32_Phdr, p_memsz), sizeof(ph->p_memsz), "p_memsz", "Bytes in memory.");
    explain_field_common(b, base + offsetof(Elf32_Phdr, p_flags), sizeof(ph->p_flags), "p_flags", "Protection flags.");
    explain_field_common(b, base + offsetof(Elf32_Phdr, p_align), sizeof(ph->p_align), "p_align", "Alignment.");
}

static void explain_shdr64(const uint8_t *b, size_t base, const Elf64_Shdr *sh, unsigned idx, const char *name)
{
    INFO("\n-- SHDR (ELF64) #%u '%s' --\n", idx, name ? name : "(noname)");
    explain_field_common(b, base + offsetof(Elf64_Shdr, sh_name), sizeof(sh->sh_name), "sh_name", "Offset into .shstrtab for section name.");
    explain_field_common(b, base + offsetof(Elf64_Shdr, sh_type), sizeof(sh->sh_type), "sh_type", "Section type SHT_*.");
    explain_field_common(b, base + offsetof(Elf64_Shdr, sh_flags), sizeof(sh->sh_flags), "sh_flags", "Section flags (ALLOC/WRITE/EXECINSTR/etc).");
    explain_field_common(b, base + offsetof(Elf64_Shdr, sh_addr), sizeof(sh->sh_addr), "sh_addr", "Virtual address if allocated.");
    explain_field_common(b, base + offsetof(Elf64_Shdr, sh_offset), sizeof(sh->sh_offset), "sh_offset", "File offset of section bytes.");
    explain_field_common(b, base + offsetof(Elf64_Shdr, sh_size), sizeof(sh->sh_size), "sh_size", "Size of section bytes in file (or mem for NOBITS).");
    explain_field_common(b, base + offsetof(Elf64_Shdr, sh_link), sizeof(sh->sh_link), "sh_link", "Type-specific link (e.g., symtab->strtab).");
    explain_field_common(b, base + offsetof(Elf64_Shdr, sh_info), sizeof(sh->sh_info), "sh_info", "Type-specific info.");
    explain_field_common(b, base + offsetof(Elf64_Shdr, sh_addralign), sizeof(sh->sh_addralign), "sh_addralign", "Alignment.");
    explain_field_common(b, base + offsetof(Elf64_Shdr, sh_entsize), sizeof(sh->sh_entsize), "sh_entsize", "Entry size for table-like sections.");
}

static void explain_shdr32(const uint8_t *b, size_t base, const Elf32_Shdr *sh, unsigned idx, const char *name)
{
    INFO("\n-- SHDR (ELF32) #%u '%s' --\n", idx, name ? name : "(noname)");
    explain_field_common(b, base + offsetof(Elf32_Shdr, sh_name), sizeof(sh->sh_name), "sh_name", "Offset into .shstrtab.");
    explain_field_common(b, base + offsetof(Elf32_Shdr, sh_type), sizeof(sh->sh_type), "sh_type", "Section type.");
    explain_field_common(b, base + offsetof(Elf32_Shdr, sh_flags), sizeof(sh->sh_flags), "sh_flags", "Section flags.");
    explain_field_common(b, base + offsetof(Elf32_Shdr, sh_addr), sizeof(sh->sh_addr), "sh_addr", "Virtual address.");
    explain_field_common(b, base + offsetof(Elf32_Shdr, sh_offset), sizeof(sh->sh_offset), "sh_offset", "File offset.");
    explain_field_common(b, base + offsetof(Elf32_Shdr, sh_size), sizeof(sh->sh_size), "sh_size", "Size.");
    explain_field_common(b, base + offsetof(Elf32_Shdr, sh_link), sizeof(sh->sh_link), "sh_link", "Link.");
    explain_field_common(b, base + offsetof(Elf32_Shdr, sh_info), sizeof(sh->sh_info), "sh_info", "Info.");
    explain_field_common(b, base + offsetof(Elf32_Shdr, sh_addralign), sizeof(sh->sh_addralign), "sh_addralign", "Alignment.");
    explain_field_common(b, base + offsetof(Elf32_Shdr, sh_entsize), sizeof(sh->sh_entsize), "sh_entsize", "Entry size.");
}

// ----------------------------- Main parser & dumper -----------------------------
static void print_e_ident_map(const unsigned char *ident)
{
    INFO("\n== e_ident (bytes 0..15) ==\n");
    for (int i = 0; i < EI_NIDENT; i++)
    {
        const char *nm = (i == EI_MAG0) ? "EI_MAG0" : (i == EI_MAG1)     ? "EI_MAG1"
                                                  : (i == EI_MAG2)       ? "EI_MAG2"
                                                  : (i == EI_MAG3)       ? "EI_MAG3"
                                                  : (i == EI_CLASS)      ? "EI_CLASS"
                                                  : (i == EI_DATA)       ? "EI_DATA"
                                                  : (i == EI_VERSION)    ? "EI_VERSION"
                                                  : (i == EI_OSABI)      ? "EI_OSABI"
                                                  : (i == EI_ABIVERSION) ? "EI_ABIVERSION"
                                                                         : "EI_PAD";
        INFO("  [byte %2d file+0x%02x] %-12s = 0x%02x", i, i, nm, ident[i]);
        if (i == EI_CLASS)
            INFO(" -> %s", elf_class_str(ident[i]));
        if (i == EI_DATA)
            INFO(" -> %s", elf_data_str(ident[i]));
        INFO("\n");
    }
    INFO("  Note: bytes 9..15 are EI_PAD/reserved.\n");
}

static int parse_and_dump(Ctx *ctx)
{
    if (ctx->sz < sizeof(Elf32_Ehdr))
    {
        ERR("File too small to contain ELF header: %zu\n", ctx->sz);
        return -1;
    }

    unsigned char *ident = ctx->buf;
    INFO("Opened '%s' (%zu bytes)\n", ctx->elf_path, ctx->sz);
    INFO("\n== ELF Identification ==\n");
    INFO("Magic: %02x %02x %02x %02x  Class=%u (%s)  Data=%u (%s)  Version=%u  OSABI=%u  ABIVer=%u\n",
         ident[EI_MAG0], ident[EI_MAG1], ident[EI_MAG2], ident[EI_MAG3],
         ident[EI_CLASS], elf_class_str(ident[EI_CLASS]),
         ident[EI_DATA], elf_data_str(ident[EI_DATA]),
         ident[EI_VERSION], ident[EI_OSABI], ident[EI_ABIVERSION]);
    print_e_ident_map(ident);

    if (!(ident[EI_MAG0] == 0x7f && ident[EI_MAG1] == 'E' && ident[EI_MAG2] == 'L' && ident[EI_MAG3] == 'F'))
    {
        ERR("Invalid ELF magic\n");
        return -1;
    }
    if (ident[EI_VERSION] != EV_CURRENT)
        WARN("Unexpected e_ident version: %u (expected %u)\n", ident[EI_VERSION], EV_CURRENT);
    if (ident[EI_DATA] != ELFDATA2LSB)
    {
        ERR("Big-endian ELF not supported (LE only, as requested)\n");
        return -1;
    }

    Regions regions;
    regions_init(&regions);
    regions_push(&regions, 0, EI_NIDENT - 1, CLASS_IDENT, "EHDR.e_ident");

    if (ctx->write_artifacts)
    {
        if (ensure_outdir(ctx->outdir) != 0)
        {
            regions_free(&regions);
            return -1;
        }
        char fn[1024];
        snprintf(fn, sizeof(fn), "%s/full_file.bin", ctx->outdir ? ctx->outdir : ".");
        if (write_file(fn, ctx->buf, ctx->sz) == 0)
            INFO("Wrote full file copy: %s\n", fn);
    }

    if (ident[EI_CLASS] == ELFCLASS64)
    {
        if (ctx->sz < sizeof(Elf64_Ehdr))
        {
            ERR("File too small for ELF64 header\n");
            regions_free(&regions);
            return -1;
        }
        const Elf64_Ehdr *eh = (const Elf64_Ehdr *)ctx->buf;
        INFO("\n== ELF Header (ELF64) ==\n");
        INFO("Type=%s(0x%04x) Machine=0x%04x Version=0x%08x Entry=0x%016" PRIx64 "\n", etype_str(eh->e_type), eh->e_type, eh->e_machine, eh->e_version, (uint64_t)eh->e_entry);
        INFO("PHOff=0x%016" PRIx64 " PHEntSize=%u PHNum=%u\n", (uint64_t)eh->e_phoff, eh->e_phentsize, eh->e_phnum);
        INFO("SHOff=0x%016" PRIx64 " SHEntSize=%u SHNum=%u SHStrIdx=%u\n", (uint64_t)eh->e_shoff, eh->e_shentsize, eh->e_shnum, eh->e_shstrndx);
        INFO("Flags=0x%08x EHSize=%u\n", eh->e_flags, eh->e_ehsize);

        if (eh->e_ehsize > 0 && (size_t)eh->e_ehsize <= ctx->sz)
            regions_push(&regions, 0, (size_t)eh->e_ehsize - 1, CLASS_EHDR, "EHDR");
        if (ctx->explain)
            explain_ehdr64(ctx->buf, eh);

        // Program headers
        Seg64 *segs = NULL;
        size_t segn = 0;
        size_t dyn_off = 0, dyn_sz = 0;
        size_t interp_off = 0, interp_sz = 0;
        if (eh->e_phoff && eh->e_phnum)
        {
            size_t ph_start = (size_t)eh->e_phoff;
            size_t ph_size = 0;
            if (mul_overflow_size((size_t)eh->e_phentsize, (size_t)eh->e_phnum, &ph_size))
            {
                ERR("PH table size overflow\n");
                regions_free(&regions);
                return -1;
            }
            INFO("\n== Program Headers (ELF64) ==\n");
            INFO("Table @ file+0x%016" PRIx64 ", entries=%u, entsize=%u (total=%zu)\n", (uint64_t)eh->e_phoff, eh->e_phnum, eh->e_phentsize, ph_size);
            if (ph_start + ph_size > ctx->sz)
            {
                ERR("PH table exceeds file\n");
                regions_free(&regions);
                return -1;
            }
            regions_push(&regions, ph_start, ph_start + ph_size - 1, CLASS_PHDR, "PHDR_TABLE");

            segn = eh->e_phnum;
            segs = (Seg64 *)calloc(segn, sizeof(Seg64));
            if (!segs)
            {
                ERR("calloc segs failed\n");
                regions_free(&regions);
                return -1;
            }

            for (uint16_t i = 0; i < eh->e_phnum; i++)
            {
                size_t base = (size_t)eh->e_phoff + (size_t)i * (size_t)eh->e_phentsize;
                if (base + sizeof(Elf64_Phdr) > ctx->sz)
                {
                    WARN("PHDR[%u] truncated\n", i);
                    break;
                }
                const Elf64_Phdr *ph = (const Elf64_Phdr *)(ctx->buf + base);
                char f[8];
                ph_flags_str(ph->p_flags, f);
                INFO("PHDR[%u]: type=%s(0x%08x) off=0x%016" PRIx64 " vaddr=0x%016" PRIx64 " paddr=0x%016" PRIx64 " filesz=0x%016" PRIx64 " memsz=0x%016" PRIx64 " flags=%s align=0x%016" PRIx64 "\n",
                     i, ph_type_name(ph->p_type), ph->p_type, (uint64_t)ph->p_offset, (uint64_t)ph->p_vaddr, (uint64_t)ph->p_paddr,
                     (uint64_t)ph->p_filesz, (uint64_t)ph->p_memsz, f, (uint64_t)ph->p_align);

                regions_push(&regions, base, base + (size_t)eh->e_phentsize - 1, CLASS_PHDR, "PHDR_ENTRY");

                segs[i].type = ph->p_type;
                segs[i].flags = ph->p_flags;
                segs[i].offset = ph->p_offset;
                segs[i].filesz = ph->p_filesz;
                segs[i].vaddr = ph->p_vaddr;
                segs[i].memsz = ph->p_memsz;
                segs[i].align = ph->p_align;

                if (ctx->explain && g_level >= L_DEBUG)
                    explain_phdr64(ctx->buf, base, ph, i);

                if (ph->p_type == PT_DYNAMIC)
                {
                    dyn_off = (size_t)ph->p_offset;
                    dyn_sz = (size_t)ph->p_filesz;
                }
                if (ph->p_type == PT_INTERP)
                {
                    interp_off = (size_t)ph->p_offset;
                    interp_sz = (size_t)ph->p_filesz;
                }

                // Mark segment data region
                if (ph->p_filesz && (size_t)ph->p_offset + (size_t)ph->p_filesz <= ctx->sz)
                {
                    regions_push(&regions, (size_t)ph->p_offset, (size_t)ph->p_offset + (size_t)ph->p_filesz - 1, CLASS_SEG, "SEGMENT_DATA");
                    // artifacts
                    dump_segment_bytes(ctx, i, "segment", ph_type_name(ph->p_type), ph->p_offset, ph->p_filesz, ph->p_vaddr);
                }
                else if (ph->p_filesz)
                {
                    WARN("Segment %u exceeds file for bytes; filesz=0x%" PRIx64 "\n", i, (uint64_t)ph->p_filesz);
                }
            }
        }
        else
        {
            INFO("\n(No program headers)\n");
        }

        // Interp
        if (interp_off && interp_sz)
            dump_interp(ctx->buf, ctx->sz, interp_off, interp_sz);

        // Section headers
        const char *shstr = NULL;
        size_t shstr_sz = 0;
        const Elf64_Shdr *shdrs = NULL;
        if (eh->e_shoff && eh->e_shnum)
        {
            size_t sh_start = (size_t)eh->e_shoff;
            size_t sh_size = 0;
            if (mul_overflow_size((size_t)eh->e_shentsize, (size_t)eh->e_shnum, &sh_size))
            {
                ERR("SH table size overflow\n");
                free(segs);
                regions_free(&regions);
                return -1;
            }
            INFO("\n== Section Headers (ELF64) ==\n");
            INFO("Table @ file+0x%016" PRIx64 ", entries=%u, entsize=%u (total=%zu)\n", (uint64_t)eh->e_shoff, eh->e_shnum, eh->e_shentsize, sh_size);
            if (sh_start + sh_size > ctx->sz)
            {
                ERR("SH table exceeds file\n");
                free(segs);
                regions_free(&regions);
                return -1;
            }
            regions_push(&regions, sh_start, sh_start + sh_size - 1, CLASS_SHDR, "SHDR_TABLE");
            shdrs = (const Elf64_Shdr *)(ctx->buf + sh_start);

            // shstrtab
            if (eh->e_shstrndx != SHN_UNDEF && eh->e_shstrndx < eh->e_shnum)
            {
                const Elf64_Shdr *shstrh = (const Elf64_Shdr *)(ctx->buf + sh_start + (size_t)eh->e_shentsize * (size_t)eh->e_shstrndx);
                if (shstrh->sh_offset + shstrh->sh_size <= ctx->sz)
                {
                    shstr = (const char *)(ctx->buf + (size_t)shstrh->sh_offset);
                    shstr_sz = (size_t)shstrh->sh_size;
                    regions_push(&regions, (size_t)shstrh->sh_offset, (size_t)(shstrh->sh_offset + shstrh->sh_size - 1), CLASS_SECT, ".shstrtab");
                }
                else
                    WARN(".shstrtab exceeds file; section names unavailable\n");
            }
            else
                WARN("e_shstrndx invalid/undefined; names unavailable\n");

            // Dump sections + mark regions + gather indexes of sym/rel sections
            size_t dynsym_idx = (size_t)-1, symtab_idx = (size_t)-1;
            size_t rel_idxs[256];
            size_t rel_n = 0;
            for (uint16_t i = 0; i < eh->e_shnum; i++)
            {
                size_t base = sh_start + (size_t)i * (size_t)eh->e_shentsize;
                regions_push(&regions, base, base + (size_t)eh->e_shentsize - 1, CLASS_SHDR, "SHDR_ENTRY");
                const Elf64_Shdr *sh = (const Elf64_Shdr *)(ctx->buf + base);
                const char *name = "(noname)";
                if (shstr && sh->sh_name < shstr_sz)
                    name = shstr + sh->sh_name;
                INFO("SECT[%u]: name='%s' type=%s(0x%08x) flags=0x%016" PRIx64 " addr=0x%016" PRIx64 " off=0x%016" PRIx64 " size=0x%016" PRIx64 " link=%u info=%u align=0x%016" PRIx64 " entsize=0x%016" PRIx64 "\n",
                     i, name, sh_type_name(sh->sh_type), sh->sh_type, (uint64_t)sh->sh_flags, (uint64_t)sh->sh_addr,
                     (uint64_t)sh->sh_offset, (uint64_t)sh->sh_size, sh->sh_link, sh->sh_info,
                     (uint64_t)sh->sh_addralign, (uint64_t)sh->sh_entsize);

                if (ctx->explain && g_level >= L_DEBUG)
                    explain_shdr64(ctx->buf, base, sh, i, name);

                if (sh->sh_type == SHT_DYNSYM)
                    dynsym_idx = i;
                if (sh->sh_type == SHT_SYMTAB)
                    symtab_idx = i;
                if (sh->sh_type == SHT_RELA || sh->sh_type == SHT_REL)
                {
                    if (rel_n < 256)
                        rel_idxs[rel_n++] = i;
                }

                if (sh->sh_type != SHT_NOBITS && sh->sh_size > 0)
                {
                    if (sh->sh_offset + sh->sh_size <= ctx->sz)
                    {
                        regions_push(&regions, (size_t)sh->sh_offset, (size_t)(sh->sh_offset + sh->sh_size - 1), CLASS_SECT, "SECTION_DATA");
                        dump_section_bytes(ctx, i, name, sh->sh_offset, sh->sh_size);
                    }
                    else
                        WARN("Section %u exceeds file; skip bytes\n", i);
                }
                else if (sh->sh_type == SHT_NOBITS)
                {
                    INFO("  -> NOBITS: occupies memory, no bytes in file (e.g., .bss)\n");
                }
            }

            // Stitching
            if (segs && shdrs)
                stitch_sections_into_segments64(shdrs, eh->e_shnum, shstr, shstr_sz, segs, segn);

            // Dynamic table via PT_DYNAMIC (preferred) or SHT_DYNAMIC (scan)
            if (dyn_off && dyn_sz && segs)
            {
                // Build LOAD segments list (for vma translation)
                size_t load_n = 0;
                for (size_t i = 0; i < segn; i++)
                    if (segs[i].type == PT_LOAD)
                        load_n++;
                Seg64 *loads = (Seg64 *)calloc(load_n, sizeof(Seg64));
                if (loads)
                {
                    size_t k = 0;
                    for (size_t i = 0; i < segn; i++)
                        if (segs[i].type == PT_LOAD)
                            loads[k++] = segs[i];
                    dump_dynamic64(ctx, loads, load_n, dyn_off, dyn_sz, &regions);
                    free(loads);
                }
            }
            else
            {
                // attempt SHT_DYNAMIC
                for (uint16_t i = 0; i < eh->e_shnum; i++)
                {
                    const Elf64_Shdr *sh = &shdrs[i];
                    if (sh->sh_type == SHT_DYNAMIC && sh->sh_offset && sh->sh_size)
                    {
                        if (segs)
                        {
                            size_t load_n = 0;
                            for (size_t j = 0; j < segn; j++)
                                if (segs[j].type == PT_LOAD)
                                    load_n++;
                            Seg64 *loads = (Seg64 *)calloc(load_n, sizeof(Seg64));
                            if (loads)
                            {
                                size_t k = 0;
                                for (size_t j = 0; j < segn; j++)
                                    if (segs[j].type == PT_LOAD)
                                        loads[k++] = segs[j];
                                dump_dynamic64(ctx, loads, load_n, (size_t)sh->sh_offset, (size_t)sh->sh_size, &regions);
                                free(loads);
                            }
                        }
                        break;
                    }
                }
            }

            // Symbols
            if (dynsym_idx != (size_t)-1)
                dump_symtab64(ctx->buf, ctx->sz, shdrs, eh->e_shnum, dynsym_idx, shstr, shstr_sz, &regions);
            if (symtab_idx != (size_t)-1)
                dump_symtab64(ctx->buf, ctx->sz, shdrs, eh->e_shnum, symtab_idx, shstr, shstr_sz, &regions);

            // Relocations
            for (size_t i = 0; i < rel_n; i++)
                dump_relocs64(ctx->buf, ctx->sz, shdrs, eh->e_shnum, rel_idxs[i], shstr, shstr_sz, &regions);
        }
        else
        {
            INFO("\n(No section headers)\n");
        }

        // Loader simulation
        if (segs && segn)
            simulate_loader_map64(eh, segs, segn);

        // Final maps/hexdumps
        if (ctx->map_only)
        {
            render_byte_map(ctx, &regions);
            free(segs);
            regions_free(&regions);
            return 0;
        }
        if (ctx->do_map)
            render_byte_map(ctx, &regions);
        hexdump_full_with_class(ctx, &regions);

        free(segs);
        regions_free(&regions);
        return 0;
    }
    else if (ident[EI_CLASS] == ELFCLASS32)
    {
        const Elf32_Ehdr *eh = (const Elf32_Ehdr *)ctx->buf;
        INFO("\n== ELF Header (ELF32) ==\n");
        INFO("Type=%s(0x%04x) Machine=0x%04x Version=0x%08x Entry=0x%08x\n", etype_str(eh->e_type), eh->e_type, eh->e_machine, eh->e_version, eh->e_entry);
        INFO("PHOff=0x%08x PHEntSize=%u PHNum=%u\n", eh->e_phoff, eh->e_phentsize, eh->e_phnum);
        INFO("SHOff=0x%08x SHEntSize=%u SHNum=%u SHStrIdx=%u\n", eh->e_shoff, eh->e_shentsize, eh->e_shnum, eh->e_shstrndx);
        INFO("Flags=0x%08x EHSize=%u\n", eh->e_flags, eh->e_ehsize);

        if (eh->e_ehsize > 0 && (size_t)eh->e_ehsize <= ctx->sz)
            regions_push(&regions, 0, (size_t)eh->e_ehsize - 1, CLASS_EHDR, "EHDR");
        if (ctx->explain)
            explain_ehdr32(ctx->buf, eh);

        // Program headers
        Seg32 *segs = NULL;
        size_t segn = 0;
        size_t dyn_off = 0, dyn_sz = 0;
        size_t interp_off = 0, interp_sz = 0;
        if (eh->e_phoff && eh->e_phnum)
        {
            size_t ph_start = (size_t)eh->e_phoff;
            size_t ph_size = 0;
            if (mul_overflow_size((size_t)eh->e_phentsize, (size_t)eh->e_phnum, &ph_size))
            {
                ERR("PH table size overflow\n");
                regions_free(&regions);
                return -1;
            }
            INFO("\n== Program Headers (ELF32) ==\n");
            INFO("Table @ file+0x%08x, entries=%u, entsize=%u (total=%zu)\n", eh->e_phoff, eh->e_phnum, eh->e_phentsize, ph_size);
            if (ph_start + ph_size > ctx->sz)
            {
                ERR("PH table exceeds file\n");
                regions_free(&regions);
                return -1;
            }
            regions_push(&regions, ph_start, ph_start + ph_size - 1, CLASS_PHDR, "PHDR_TABLE");

            segn = eh->e_phnum;
            segs = (Seg32 *)calloc(segn, sizeof(Seg32));
            if (!segs)
            {
                ERR("calloc segs failed\n");
                regions_free(&regions);
                return -1;
            }

            for (uint16_t i = 0; i < eh->e_phnum; i++)
            {
                size_t base = (size_t)eh->e_phoff + (size_t)i * (size_t)eh->e_phentsize;
                if (base + sizeof(Elf32_Phdr) > ctx->sz)
                {
                    WARN("PHDR[%u] truncated\n", i);
                    break;
                }
                const Elf32_Phdr *ph = (const Elf32_Phdr *)(ctx->buf + base);
                char f[8];
                ph_flags_str(ph->p_flags, f);
                INFO("PHDR[%u]: type=%s(0x%08x) off=0x%08x vaddr=0x%08x paddr=0x%08x filesz=0x%08x memsz=0x%08x flags=%s align=0x%08x\n",
                     i, ph_type_name(ph->p_type), ph->p_type, ph->p_offset, ph->p_vaddr, ph->p_paddr,
                     ph->p_filesz, ph->p_memsz, f, ph->p_align);

                regions_push(&regions, base, base + (size_t)eh->e_phentsize - 1, CLASS_PHDR, "PHDR_ENTRY");

                segs[i].type = ph->p_type;
                segs[i].flags = ph->p_flags;
                segs[i].offset = ph->p_offset;
                segs[i].filesz = ph->p_filesz;
                segs[i].vaddr = ph->p_vaddr;
                segs[i].memsz = ph->p_memsz;
                segs[i].align = ph->p_align;

                if (ctx->explain && g_level >= L_DEBUG)
                    explain_phdr32(ctx->buf, base, ph, i);

                if (ph->p_type == PT_DYNAMIC)
                {
                    dyn_off = (size_t)ph->p_offset;
                    dyn_sz = (size_t)ph->p_filesz;
                }
                if (ph->p_type == PT_INTERP)
                {
                    interp_off = (size_t)ph->p_offset;
                    interp_sz = (size_t)ph->p_filesz;
                }

                if (ph->p_filesz && (size_t)ph->p_offset + (size_t)ph->p_filesz <= ctx->sz)
                {
                    regions_push(&regions, (size_t)ph->p_offset, (size_t)ph->p_offset + (size_t)ph->p_filesz - 1, CLASS_SEG, "SEGMENT_DATA");
                    dump_segment_bytes(ctx, i, "segment", ph_type_name(ph->p_type), ph->p_offset, ph->p_filesz, ph->p_vaddr);
                }
                else if (ph->p_filesz)
                {
                    WARN("Segment %u exceeds file\n", i);
                }
            }
        }
        if (interp_off && interp_sz)
            dump_interp(ctx->buf, ctx->sz, interp_off, interp_sz);

        // Sections
        const char *shstr = NULL;
        size_t shstr_sz = 0;
        const Elf32_Shdr *shdrs = NULL;
        if (eh->e_shoff && eh->e_shnum)
        {
            size_t sh_start = (size_t)eh->e_shoff;
            size_t sh_size = 0;
            if (mul_overflow_size((size_t)eh->e_shentsize, (size_t)eh->e_shnum, &sh_size))
            {
                ERR("SH table size overflow\n");
                free(segs);
                regions_free(&regions);
                return -1;
            }
            INFO("\n== Section Headers (ELF32) ==\n");
            INFO("Table @ file+0x%08x, entries=%u, entsize=%u (total=%zu)\n", eh->e_shoff, eh->e_shnum, eh->e_shentsize, sh_size);
            if (sh_start + sh_size > ctx->sz)
            {
                ERR("SH table exceeds file\n");
                free(segs);
                regions_free(&regions);
                return -1;
            }
            regions_push(&regions, sh_start, sh_start + sh_size - 1, CLASS_SHDR, "SHDR_TABLE");
            shdrs = (const Elf32_Shdr *)(ctx->buf + sh_start);

            if (eh->e_shstrndx != SHN_UNDEF && eh->e_shstrndx < eh->e_shnum)
            {
                const Elf32_Shdr *shstrh = (const Elf32_Shdr *)(ctx->buf + sh_start + (size_t)eh->e_shentsize * (size_t)eh->e_shstrndx);
                if ((size_t)shstrh->sh_offset + (size_t)shstrh->sh_size <= ctx->sz)
                {
                    shstr = (const char *)(ctx->buf + (size_t)shstrh->sh_offset);
                    shstr_sz = (size_t)shstrh->sh_size;
                    regions_push(&regions, (size_t)shstrh->sh_offset, (size_t)((size_t)shstrh->sh_offset + (size_t)shstrh->sh_size - 1), CLASS_SECT, ".shstrtab");
                }
            }

            size_t dynsym_idx = (size_t)-1, symtab_idx = (size_t)-1;
            size_t rel_idxs[256];
            size_t rel_n = 0;

            for (uint16_t i = 0; i < eh->e_shnum; i++)
            {
                size_t base = sh_start + (size_t)i * (size_t)eh->e_shentsize;
                regions_push(&regions, base, base + (size_t)eh->e_shentsize - 1, CLASS_SHDR, "SHDR_ENTRY");
                const Elf32_Shdr *sh = (const Elf32_Shdr *)(ctx->buf + base);
                const char *name = "(noname)";
                if (shstr && sh->sh_name < shstr_sz)
                    name = shstr + sh->sh_name;
                INFO("SECT[%u]: name='%s' type=%s(0x%08x) flags=0x%08x addr=0x%08x off=0x%08x size=0x%08x link=%u info=%u align=0x%08x entsize=0x%08x\n",
                     i, name, sh_type_name(sh->sh_type), sh->sh_type, sh->sh_flags, sh->sh_addr, sh->sh_offset, sh->sh_size,
                     sh->sh_link, sh->sh_info, sh->sh_addralign, sh->sh_entsize);
                if (ctx->explain && g_level >= L_DEBUG)
                    explain_shdr32(ctx->buf, base, sh, i, name);

                if (sh->sh_type == SHT_DYNSYM)
                    dynsym_idx = i;
                if (sh->sh_type == SHT_SYMTAB)
                    symtab_idx = i;
                if (sh->sh_type == SHT_RELA || sh->sh_type == SHT_REL)
                {
                    if (rel_n < 256)
                        rel_idxs[rel_n++] = i;
                }

                if (sh->sh_type != SHT_NOBITS && sh->sh_size > 0)
                {
                    if ((size_t)sh->sh_offset + (size_t)sh->sh_size <= ctx->sz)
                    {
                        regions_push(&regions, (size_t)sh->sh_offset, (size_t)((size_t)sh->sh_offset + (size_t)sh->sh_size - 1), CLASS_SECT, "SECTION_DATA");
                        dump_section_bytes(ctx, i, name, sh->sh_offset, sh->sh_size);
                    }
                }
            }

            if (segs && shdrs)
                stitch_sections_into_segments32(shdrs, eh->e_shnum, shstr, shstr_sz, segs, segn);

            // Dynamic
            if (dyn_off && dyn_sz && segs)
            {
                size_t load_n = 0;
                for (size_t i = 0; i < segn; i++)
                    if (segs[i].type == PT_LOAD)
                        load_n++;
                Seg32 *loads = (Seg32 *)calloc(load_n, sizeof(Seg32));
                if (loads)
                {
                    size_t k = 0;
                    for (size_t i = 0; i < segn; i++)
                        if (segs[i].type == PT_LOAD)
                            loads[k++] = segs[i];
                    dump_dynamic32(ctx, loads, load_n, dyn_off, dyn_sz, &regions);
                    free(loads);
                }
            }

            // Symbols
            if (dynsym_idx != (size_t)-1)
                dump_symtab32(ctx->buf, ctx->sz, shdrs, eh->e_shnum, dynsym_idx, shstr, shstr_sz, &regions);
            if (symtab_idx != (size_t)-1)
                dump_symtab32(ctx->buf, ctx->sz, shdrs, eh->e_shnum, symtab_idx, shstr, shstr_sz, &regions);

            // Relocs
            for (size_t i = 0; i < rel_n; i++)
                dump_relocs32(ctx->buf, ctx->sz, shdrs, eh->e_shnum, rel_idxs[i], shstr, shstr_sz, &regions);
        }

        // Loader simulation
        if (segs && segn)
            simulate_loader_map32(eh, segs, segn);

        if (ctx->map_only)
        {
            render_byte_map(ctx, &regions);
            free(segs);
            regions_free(&regions);
            return 0;
        }
        if (ctx->do_map)
            render_byte_map(ctx, &regions);
        hexdump_full_with_class(ctx, &regions);

        free(segs);
        regions_free(&regions);
        return 0;
    }
    else
    {
        ERR("Unsupported ELF class: %u\n", ident[EI_CLASS]);
        regions_free(&regions);
        return -1;
    }
}

// ----------------------------- CLI -----------------------------

static void usage(const char *argv0)
{
    INFO("Usage: %s [options] <elf-file>\n", argv0);

    INFO("\n==============================\n");
    INFO("ELFDUMP: read-the-logs-and-learn ELF\n");
    INFO("==============================\n\n");

    INFO("This tool is intentionally verbose. The goal is: by reading the output,\n");
    INFO("you should understand how ELF bytes are structured (stitched) and how\n");
    INFO("a loader *would* interpret them (without actually executing).\n\n");

    INFO("Key concept: ELF has TWO views over the same file bytes:\n");
    INFO("  (1) Runtime/loader view : Program Headers (PHDR) describe SEGMENTS.\n");
    INFO("      PT_LOAD segments drive mapping into memory.\n");
    INFO("  (2) Linker/tool view    : Section Headers (SHDR) describe SECTIONS.\n");
    INFO("      Used mostly by linkers/debuggers/tools.\n\n");

    INFO("Because these are two different views, overlaps are NORMAL:\n");
    INFO("  - One segment can contain many sections.\n");
    INFO("  - The first PT_LOAD page often contains the ELF header + PHDR table.\n\n");

    INFO("Default behavior is set for maximum learning:\n");
    INFO("  - explanations ON\n");
    INFO("  - per-byte map ON\n");
    INFO("  - full-file hexdump ON\n");
    INFO("  - write artifacts (.bin dumps) ON\n\n");

    INFO("Options:\n");
    INFO("  -v/-vv/-vvv            Increase log verbosity (INFO->DEBUG->TRACE)\n");
    INFO("  --log-level <lvl>      error|warn|info|debug|trace (overrides -v)\n");
    INFO("  --explain              Per-field byte-by-byte explanations (default ON)\n");
    INFO("  --no-explain           Disable explanations\n");
    INFO("  --full-hexdump         Full file hexdump (default ON)\n");
    INFO("  --no-full-hexdump      Disable full hexdump\n");
    INFO("  --map                  Print per-byte classification map (default ON)\n");
    INFO("  --map-only             Only print the map (skip other logs except ident)\n");
    INFO("  --line-bytes N         Line width for hexdump/map (default 16)\n");
    INFO("  --outdir DIR           Output directory for .bin artifacts (default ./elfdump_out)\n");
    INFO("  --no-artifacts         Do not write any .bin files\n");
    INFO("  -h/--help              Help\n\n");

    INFO("------------------------------\n");
    INFO("Examples (ELF32)\n");
    INFO("------------------------------\n");
    INFO("  # Max learning output (recommended)\n");
    INFO("  %s -vvv --outdir dump32 ./your32bit.elf > dump32/log.txt 2>&1\n\n", argv0);

    INFO("  # Map-only (quick view of stitching/overlaps)\n");
    INFO("  %s --map-only --line-bytes 16 ./your32bit.elf\n\n", argv0);

    INFO("  # Disable artifacts (logs only)\n");
    INFO("  %s --no-artifacts ./your32bit.elf\n\n", argv0);

    INFO("------------------------------\n");
    INFO("Examples (ELF64)\n");
    INFO("------------------------------\n");
    INFO("  # Max learning output (recommended)\n");
    INFO("  %s -vvv --outdir dump64 ./your64bit.elf > dump64/log.txt 2>&1\n\n", argv0);

    INFO("  # Reduce noise but keep structure\n");
    INFO("  %s --no-full-hexdump ./your64bit.elf\n\n", argv0);

    INFO("------------------------------\n");
    INFO("Legend (byte-map)\n");
    INFO("------------------------------\n");
    INFO("Primary row letters:\n");
    INFO("  i=EHDR.e_ident, E=ELF header, P=PHDR table, H=SHDR table,\n");
    INFO("  G=Segment bytes, S=Section bytes, D=Dynamic, Y=Symbols,\n");
    INFO("  R=Relocs, h=Hash, -=Unclassified\n");
    INFO("Overlap row:\n");
    INFO("  '.' single owner; '+' multiple owners (normal in ELF).\n\n");
}

int main(int argc, char **argv)
{
    Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    // Defaults for "all" as you requested
    ctx.explain = 1;
    ctx.full_hexdump = 1;
    ctx.do_map = 1;
    ctx.map_only = 0;
    ctx.write_artifacts = 1;
    ctx.outdir = "elfdump_out";
    ctx.line_bytes = 16;

    const char *log_override = NULL;

    for (int i = 1; i < argc; i++)
    {
        if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help"))
        {
            usage(argv[0]);
            return 0;
        }
        else if (!strcmp(argv[i], "-v"))
        {
            if (g_level < L_DEBUG)
                g_level = (LogLevel)(g_level + 1);
        }
        else if (!strcmp(argv[i], "-vv"))
        {
            g_level = L_DEBUG;
        }
        else if (!strcmp(argv[i], "-vvv"))
        {
            g_level = L_TRACE;
        }
        else if (!strcmp(argv[i], "--log-level"))
        {
            if (i + 1 >= argc)
            {
                ERR("Missing value after --log-level\n");
                return 1;
            }
            log_override = argv[++i];
        }
        else if (!strcmp(argv[i], "--explain"))
            ctx.explain = 1;
        else if (!strcmp(argv[i], "--no-explain"))
            ctx.explain = 0;
        else if (!strcmp(argv[i], "--full-hexdump"))
            ctx.full_hexdump = 1;
        else if (!strcmp(argv[i], "--no-full-hexdump"))
            ctx.full_hexdump = 0;
        else if (!strcmp(argv[i], "--map"))
            ctx.do_map = 1;
        else if (!strcmp(argv[i], "--map-only"))
        {
            ctx.do_map = 1;
            ctx.map_only = 1;
        }
        else if (!strcmp(argv[i], "--line-bytes"))
        {
            if (i + 1 >= argc)
            {
                ERR("Missing value after --line-bytes\n");
                return 1;
            }
            ctx.line_bytes = (size_t)strtoull(argv[++i], NULL, 0);
            if (ctx.line_bytes == 0)
                ctx.line_bytes = 16;
        }
        else if (!strcmp(argv[i], "--outdir"))
        {
            if (i + 1 >= argc)
            {
                ERR("Missing value after --outdir\n");
                return 1;
            }
            ctx.outdir = argv[++i];
        }
        else if (!strcmp(argv[i], "--no-artifacts"))
            ctx.write_artifacts = 0;
        else if (argv[i][0] == '-')
        {
            ERR("Unknown option: %s\n", argv[i]);
            return 1;
        }
        else
            ctx.elf_path = argv[i];
    }

    if (log_override)
        g_level = parse_level(log_override);

    if (!ctx.elf_path)
    {
        usage(argv[0]);
        return 1;
    }

    if (ctx.write_artifacts)
    {
        if (ensure_outdir(ctx.outdir) != 0)
            return 1;
    }

    if (load_file(ctx.elf_path, &ctx.buf, &ctx.sz) != 0)
        return 1;

    int rc = parse_and_dump(&ctx);
    free(ctx.buf);

    if (rc == 0)
        INFO("\n== Done ==\n");
    else
        ERR("\n== Failed rc=%d ==\n", rc);
    return rc == 0 ? 0 : 1;
}
