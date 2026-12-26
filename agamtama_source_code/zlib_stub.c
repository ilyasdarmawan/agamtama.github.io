#include <stddef.h>

typedef void *voidpf;
typedef unsigned int uInt;
typedef unsigned long uLong;
typedef unsigned char Byte;

typedef struct z_stream_s {
    Byte *next_in;
    uInt avail_in;
    uLong total_in;
    Byte *next_out;
    uInt avail_out;
    uLong total_out;
    char *msg;
    void *state;
    void *zalloc;
    void *zfree;
    void *opaque;
    int data_type;
    uLong adler;
    uLong reserved;
} z_stream;

#define Z_OK 0
#define Z_STREAM_END 1
#define Z_ERRNO (-1)
#define Z_STREAM_ERROR (-2)

int deflateInit_(z_stream *strm, int level, const char *version, int stream_size) {
    (void)strm; (void)level; (void)version; (void)stream_size;
    return Z_STREAM_ERROR;
}

int deflate(z_stream *strm, int flush) {
    (void)strm; (void)flush;
    return Z_STREAM_ERROR;
}

int deflateEnd(z_stream *strm) {
    (void)strm;
    return Z_OK;
}

int inflateInit_(z_stream *strm, const char *version, int stream_size) {
    (void)strm; (void)version; (void)stream_size;
    return Z_STREAM_ERROR;
}

int inflate(z_stream *strm, int flush) {
    (void)strm; (void)flush;
    return Z_STREAM_ERROR;
}

int inflateEnd(z_stream *strm) {
    (void)strm;
    return Z_OK;
}

int compress(Byte *dest, uLong *destLen, const Byte *source, uLong sourceLen) {
    (void)dest; (void)destLen; (void)source; (void)sourceLen;
    return Z_STREAM_ERROR;
}

int uncompress(Byte *dest, uLong *destLen, const Byte *source, uLong sourceLen) {
    (void)dest; (void)destLen; (void)source; (void)sourceLen;
    return Z_STREAM_ERROR;
}

const char *zError(int err) {
    (void)err;
    return "zlib disabled";
}