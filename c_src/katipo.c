#include <stdlib.h>
#include <event2/event.h>
#include <event2/bufferevent.h>
#include <event2/buffer.h>

#if LIBEVENT_VERSION_NUMBER < 0x02010100
#error "katipo needs libevent 2.1.1 or later (for event_base_update_cache_time)"
#endif
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/resource.h>
#include <unistd.h>
#include <assert.h>
#include <stdio.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#include <getopt.h>
#include <arpa/inet.h>
#include <err.h>
#include <limits.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <signal.h>
#include <ei.h>
#include <curl/curl.h>

#define KATIPO_GET 0
#define KATIPO_POST 1
#define KATIPO_PUT 2
#define KATIPO_HEAD 3
#define KATIPO_OPTIONS 4
#define KATIPO_PATCH 5
#define KATIPO_DELETE 6

/* A buffered body goes to Erlang in one {packet, 4} frame, after its term,
 * and the frame length is 32 bits; the slack covers the term. */
#define MAX_BUFFERED_BODY ((size_t)UINT32_MAX - 16 * 1024 * 1024)

/* CURLMOPT_MAXCONNECTS when the pool sets neither it nor
 * max_total_connections: more connections than a worker usually has open,
 * or half the open-file limit if that is less. */
#define DEFAULT_MAXCONNECTS 1024L

/* Frames from Erlang are read into a buffer this size, as many to a read
 * as fit; a larger one is read into a buffer of its own. The fuzz target
 * makes it small, to reach both with small inputs. */
#ifndef KATIPO_RBUF_SIZE
#define KATIPO_RBUF_SIZE (256 * 1024)
#endif

/* Writes to Erlang: libevent's default cap on a single write, and the cap
 * and pipe size once a frame is this large (size_writes). */
#define SMALL_WRITE (16 * 1024)
#define LARGE_FRAME (64 * 1024)
#define LARGE_WRITE (1024 * 1024)
#define LARGE_PIPE (1024 * 1024)

/* Linux's, which glibc declares only under _GNU_SOURCE. */
#if defined(__linux__) && !defined(F_SETPIPE_SZ)
#define F_SETPIPE_SZ 1031
#endif

#define K_CURLOPT_CONNECTTIMEOUT_MS 5
#define K_CURLOPT_FOLLOWLOCATION 6
#define K_CURLOPT_SSL_VERIFYHOST 7
#define K_CURLOPT_TIMEOUT_MS 8
#define K_CURLOPT_MAXREDIRS 9
#define K_CURLOPT_SSL_VERIFYPEER 10
#define K_CURLOPT_CAPATH 11
#define K_CURLOPT_HTTP_AUTH 12
#define K_CURLOPT_USERNAME 13
#define K_CURLOPT_PASSWORD 14
#define K_CURLOPT_PROXY 15
#define K_CURLOPT_CACERT 16
#define K_CURLOPT_TCP_FASTOPEN 17
#define K_CURLOPT_INTERFACE 18
#define K_CURLOPT_UNIX_SOCKET_PATH 19
#define K_CURLOPT_DOH_URL 21
#define K_CURLOPT_HTTP_VERSION 22
#define K_CURLOPT_VERBOSE 23
#define K_CURLOPT_SSLCERT 24
#define K_CURLOPT_SSLKEY 25
#define K_CURLOPT_SSLKEY_BLOB 26
#define K_CURLOPT_KEYPASSWD 27
#define K_CURLOPT_USERPWD 28
#define K_CURLOPT_SSLVERSION 29
#define K_CURLOPT_DNS_CACHE_TIMEOUT 31
#define K_CURLOPT_CA_CACHE_TIMEOUT 32
#define K_CURLOPT_PIPEWAIT 33
#define K_CURLOPT_STREAM 34
#define K_CURLOPT_STREAM_WINDOW 35
#define K_CURLOPT_LOW_SPEED_LIMIT 36
#define K_CURLOPT_LOW_SPEED_TIME 37
#define K_CURLOPT_MAX_BODY_SIZE 38
#define K_CURLOPT_DECODE 39

#define K_CURLAUTH_BASIC 100
#define K_CURLAUTH_DIGEST 101
#define K_CURLAUTH_UNDEFINED 102
#define K_CURLAUTH_NTLM 103
#define K_CURLAUTH_NEGOTIATE 104

typedef struct _GlobalInfo {
  struct event_base *evbase;
  struct event *timer_event;
  CURLM *multi;
  CURLSH *shobject;
  int still_running;
  curl_version_info_data *ver;
  struct bufferevent *to_erlang;
  int pipe_grown; /* to_erlang's pipe has been made larger, or tried */
  /* Reading frames from Erlang (erl_input): rbuf holds rlen bytes, whole
   * frames and the start of the next; a frame too large for it is read
   * straight into fbuf, which has fhave of its flen bytes so far. */
  struct event *from_erlang;
  char *rbuf;
  size_t rlen;
  char *fbuf;
  size_t flen, fhave;
  /* The in-flight transfers, hashed by ref, so that a command (a cancel,
   * or a flow or body command, one per chunk) finds its own by its
   * {pid, ref} identity without a scan, which made many concurrent
   * streams quadratic. nbuckets is a power of two, and at least nconns. */
  struct _ConnInfo **buckets;
  size_t nbuckets;
  size_t nconns;
} GlobalInfo;

typedef struct _ConnInfo {
  CURL *easy;
  char *url;
  erlang_pid *pid;
  erlang_ref *ref;
  struct evbuffer *body; /* the buffered response body */
  GlobalInfo *global;
  char error[CURL_ERROR_SIZE];
  size_t num_headers;
  ei_x_buff resp_headers; /* num_headers binaries, already encoded */
  /* The current header block is an interim (1xx) response's, and the
   * header block of a non-interim response has ended, so any header line
   * before the next status line is a trailer. See header_cb. */
  int interim;
  int headers_ended;
  struct curl_slist *req_headers;
  struct curl_slist *req_cookies;
  long response_code;
  char *post_data;
  long post_data_size;
  /* body => {file, Path}: curl reads the body from upload_path (read_cb),
   * seeking back to re-send it after a redirect (seek_cb). The file is
   * opened on curl's first read, so a transfer queued for a connection
   * holds no descriptor; upload_fd is -1 until then. upload_size is its
   * size when the request was made, the Content-Length, and upload_pos
   * where the next read starts. upload_path is NULL when the body is
   * post_data. */
  char *upload_path;
  int upload_fd;
  curl_off_t upload_size;
  curl_off_t upload_pos;
  /* body => {stream, _}: the caller sends the body on demand. read_stream_cb
   * hands curl what upload_buf holds; when it is empty it sends one demand
   * (demanded until the answer arrives), sets upload_paused and pauses the
   * upload until body_conn buffers the answer.
   * upload_size is the declared length, or -1 to send it chunked, and
   * upload_pos counts the bytes the caller has sent. */
  int upload_stream;
  struct evbuffer *upload_buf;
  int upload_eof;
  int demanded;
  int upload_paused;
  /* Streaming (stream => true): body bytes are forwarded as they arrive
   * instead of being buffered in `body`. headers_sent tracks the one-time
   * headers message that precedes the first chunk (or the done message for
   * bodyless responses). window is the remaining chunk-message credits
   * (-1 = unbounded); at zero the transfer is paused until the consumer
   * grants more via a flow command. */
  int stream;
  int headers_sent;
  long window;
  int paused;
  /* max_body_size: whether the response body is limited, to how many
   * bytes, how many write_cb has taken so far (decoded, if decode), and
   * whether the current response is content-encoded and decoded, so that
   * its Content-Length is not the size of the body given. */
  int body_limited;
  curl_off_t max_body_size;
  curl_off_t body_size;
  int decode;
  int encoded;
  /* Why the port failed the transfer, or CURLE_OK: a bad upload, or a
   * response body over max_body_size. The read or write callback then
   * aborts, and complete_conn reports this and fail_msg rather than what
   * curl saw. fail_msg has room for a path as long as Linux allows and the
   * reason, which curl's CURL_ERROR_SIZE does not. */
  CURLcode fail_code;
  char fail_msg[4096 + 256];
  // metrics
  double total_time;
  double namelookup_time;
  double connect_time;
  double appconnect_time;
  double pretransfer_time;
  double redirect_time;
  double starttransfer_time;
  struct _ConnInfo *hnext; /* GlobalInfo.buckets chain */
} ConnInfo;

typedef struct _SockInfo {
  curl_socket_t sockfd;
  CURL *easy;
  int action;
  long timeout;
  struct event *ev;
  int evset;
  GlobalInfo *global;
} SockInfo;

typedef struct _EasyOpts {
  long curlopt_connecttimeout_ms;
  long curlopt_followlocation;
  long curlopt_ssl_verifyhost;
  long curlopt_ssl_verifypeer;
  char *curlopt_capath;
  char *curlopt_cacert;
  long curlopt_timeout_ms;
  long curlopt_maxredirs;
  long curlopt_http_auth;
  char *curlopt_username;
  char *curlopt_password;
  char *curlopt_proxy;
  long curlopt_tcp_fastopen;
  char *curlopt_interface;
  char *curlopt_unix_socket_path;
  char *curlopt_doh_url;
  long curlopt_http_version;
  long curlopt_verbose;
  char *curlopt_sslcert;
  char *curlopt_sslkey;
  char *curlopt_sslkey_blob;
  long curlopt_sslkey_blob_size;
  char *curlopt_keypasswd;
  char *curlopt_userpwd;
  long curlopt_sslversion;
  long curlopt_dns_cache_timeout;
  long curlopt_ca_cache_timeout;
  long curlopt_pipewait;
  long curlopt_stream;
  long curlopt_stream_window;
  long curlopt_low_speed_limit;
  long curlopt_low_speed_time;
  long curlopt_max_body_size;
  long curlopt_decode;
} EasyOpts;

/* A request body as Erlang sent it: iodata (data, size), a file to read
 * (path), or a stream the caller sends on demand (stream, length). */
typedef struct _ReqBody {
  char *data;
  int size;
  char *path;
  int stream;
  curl_off_t length;
} ReqBody;

/* Error codes curl has renamed, by their current names. The old names
 * live on only as aliases, which CURL_NO_OLDIES hides; an older curl has
 * only the old ones. */
#if LIBCURL_VERSION_NUM < 0x073300 /* 7.51.0 */
#define CURLE_WEIRD_SERVER_REPLY CURLE_FTP_WEIRD_SERVER_REPLY
#endif
#if LIBCURL_VERSION_NUM < 0x074E00 /* 7.78.0 */
#define CURLE_SETOPT_OPTION_SYNTAX CURLE_TELNET_OPTION_SYNTAX
#endif
#if LIBCURL_VERSION_NUM < 0x080B01 /* 8.11.1 */
#define CURLE_OBSOLETE34 CURLE_HTTP_POST_ERROR
#define CURLE_OBSOLETE41 CURLE_FUNCTION_NOT_FOUND
#endif

static const char *curl_error_code(CURLcode error) {
  switch (error) {
    case CURLE_OK:
      return "ok";
    case CURLE_UNSUPPORTED_PROTOCOL:
      return "unsupported_protocol";
    case CURLE_FAILED_INIT:
      return "failed_init";
    case CURLE_URL_MALFORMAT:
      return "url_malformat";
    case CURLE_NOT_BUILT_IN:
      return "not_built_in";
    case CURLE_COULDNT_RESOLVE_PROXY:
      return "couldnt_resolve_proxy";
    case CURLE_COULDNT_RESOLVE_HOST:
      return "couldnt_resolve_host";
    case CURLE_COULDNT_CONNECT:
      return "couldnt_connect";
    case CURLE_WEIRD_SERVER_REPLY:
      return "ftp_weird_server_reply";
    case CURLE_REMOTE_ACCESS_DENIED:
      return "remote_access_denied";
    case CURLE_FTP_ACCEPT_FAILED:
      return "ftp_accept_failed";
    case CURLE_FTP_WEIRD_PASS_REPLY:
      return "ftp_weird_pass_reply";
    case CURLE_FTP_ACCEPT_TIMEOUT:
      return "ftp_accept_timeout";
    case CURLE_FTP_WEIRD_PASV_REPLY:
      return "ftp_weird_pasv_reply";
    case CURLE_FTP_WEIRD_227_FORMAT:
      return "ftp_weird_227_format";
    case CURLE_FTP_CANT_GET_HOST:
      return "ftp_cant_get_host";
    #if LIBCURL_VERSION_NUM >= 0x072600 /* Available since 7.38.0 */
    case CURLE_HTTP2:
      return "http2";
    #endif
    case CURLE_FTP_COULDNT_SET_TYPE:
      return "ftp_couldnt_set_type";
    case CURLE_PARTIAL_FILE:
      return "partial_file";
    case CURLE_FTP_COULDNT_RETR_FILE:
      return "ftp_couldnt_retr_file";
    case CURLE_OBSOLETE20:
      return "obsolete20";
    case CURLE_QUOTE_ERROR:
      return "quote_error";
    case CURLE_HTTP_RETURNED_ERROR:
      return "http_returned_error";
    case CURLE_WRITE_ERROR:
      return "write_error";
    case CURLE_OBSOLETE24:
      return "obsolete24";
    case CURLE_UPLOAD_FAILED:
      return "upload_failed";
    case CURLE_READ_ERROR:
      return "read_error";
    case CURLE_OUT_OF_MEMORY:
      return "out_of_memory";
    case CURLE_OPERATION_TIMEDOUT:
      return "operation_timedout";
    case CURLE_OBSOLETE29:
      return "obsolete29";
    case CURLE_FTP_PORT_FAILED:
      return "ftp_port_failed";
    case CURLE_FTP_COULDNT_USE_REST:
      return "ftp_couldnt_use_rest";
    case CURLE_OBSOLETE32:
      return "obsolete32";
    case CURLE_RANGE_ERROR:
      return "range_error";
    case CURLE_OBSOLETE34:
      return "http_post_error";
    case CURLE_SSL_CONNECT_ERROR:
      return "ssl_connect_error";
    case CURLE_BAD_DOWNLOAD_RESUME:
      return "bad_download_resume";
    case CURLE_FILE_COULDNT_READ_FILE:
      return "file_couldnt_read_file";
    case CURLE_LDAP_CANNOT_BIND:
      return "ldap_cannot_bind";
    case CURLE_LDAP_SEARCH_FAILED:
      return "ldap_search_failed";
    case CURLE_OBSOLETE40:
      return "obsolete40";
    case CURLE_OBSOLETE41:
      return "function_not_found";
    case CURLE_ABORTED_BY_CALLBACK:
      return "aborted_by_callback";
    case CURLE_BAD_FUNCTION_ARGUMENT:
      return "bad_function_argument";
    case CURLE_OBSOLETE44:
      return "obsolete44";
    case CURLE_INTERFACE_FAILED:
      return "interface_failed";
    case CURLE_OBSOLETE46:
      return "obsolete46";
    case CURLE_TOO_MANY_REDIRECTS:
      return "too_many_redirects";
    case CURLE_UNKNOWN_OPTION:
      return "unknown_option";
    case CURLE_SETOPT_OPTION_SYNTAX:
      return "telnet_option_syntax";
    case CURLE_OBSOLETE50:
      return "obsolete50";
    case CURLE_GOT_NOTHING:
      return "got_nothing";
    case CURLE_SSL_ENGINE_NOTFOUND:
      return "ssl_engine_notfound";
    case CURLE_SSL_ENGINE_SETFAILED:
      return "ssl_engine_setfailed";
    case CURLE_SEND_ERROR:
      return "send_error";
    case CURLE_RECV_ERROR:
      return "recv_error";
    case CURLE_OBSOLETE57:
      return "obsolete57";
    case CURLE_SSL_CERTPROBLEM:
      return "ssl_certproblem";
    case CURLE_SSL_CIPHER:
      return "ssl_cipher";
    #if LIBCURL_VERSION_NUM < 0x073E00 /* Gone since 7.62.0 */
    case CURLE_SSL_CACERT:
      return "ssl_cacert";
    #else
    case CURLE_PEER_FAILED_VERIFICATION:
      return "peer_failed_verification";
    #endif
    case CURLE_BAD_CONTENT_ENCODING:
      return "bad_content_encoding";
#if LIBCURL_VERSION_NUM < 0x075200 /* Removed in 7.82.0 */
    case CURLE_LDAP_INVALID_URL:
      return "ldap_invalid_url";
#endif
    case CURLE_FILESIZE_EXCEEDED:
      return "filesize_exceeded";
    case CURLE_USE_SSL_FAILED:
      return "use_ssl_failed";
    case CURLE_SEND_FAIL_REWIND:
      return "send_fail_rewind";
    case CURLE_SSL_ENGINE_INITFAILED:
      return "ssl_engine_initfailed";
    case CURLE_LOGIN_DENIED:
      return "login_denied";
    case CURLE_TFTP_NOTFOUND:
      return "tftp_notfound";
    case CURLE_TFTP_PERM:
      return "tftp_perm";
    case CURLE_REMOTE_DISK_FULL:
      return "remote_disk_full";
    case CURLE_TFTP_ILLEGAL:
      return "tftp_illegal";
    case CURLE_TFTP_UNKNOWNID:
      return "tftp_unknownid";
    case CURLE_REMOTE_FILE_EXISTS:
      return "remote_file_exists";
    case CURLE_TFTP_NOSUCHUSER:
      return "tftp_nosuchuser";
#if LIBCURL_VERSION_NUM < 0x075200 /* Removed in 7.82.0 */
    case CURLE_CONV_FAILED:
      return "conv_failed";
    case CURLE_CONV_REQD:
      return "conv_reqd";
#endif
    case CURLE_SSL_CACERT_BADFILE:
      return "ssl_cacert_badfile";
    case CURLE_REMOTE_FILE_NOT_FOUND:
      return "remote_file_not_found";
    case CURLE_SSH:
      return "ssh";
    case CURLE_SSL_SHUTDOWN_FAILED:
      return "ssl_shutdown_failed";
    case CURLE_AGAIN:
      return "again";
    case CURLE_SSL_CRL_BADFILE:
      return "ssl_crl_badfile";
    case CURLE_SSL_ISSUER_ERROR:
      return "ssl_issuer_error";
    case CURLE_FTP_PRET_FAILED:
      return "ftp_pret_failed";
    case CURLE_RTSP_CSEQ_ERROR:
      return "rtsp_cseq_error";
    case CURLE_RTSP_SESSION_ERROR:
      return "rtsp_session_error";
    case CURLE_FTP_BAD_FILE_LIST:
      return "ftp_bad_file_list";
    case CURLE_CHUNK_FAILED:
      return "chunk_failed";
    case CURLE_NO_CONNECTION_AVAILABLE:
      return "no_connection_available";
    #if LIBCURL_VERSION_NUM < 0x072600 /* Gone since 7.38.0 */
    case CURLE_OBSOLETE16:
      return "obsolete16";
    #endif
#if LIBCURL_VERSION_NUM >= 0x072700 /* 7.39.0 */
    case CURLE_SSL_PINNEDPUBKEYNOTMATCH:
      return "ssl_pinnedpubkeynotmatch";
#endif
#if LIBCURL_VERSION_NUM >= 0x072900 /* 7.41.0 */
    case CURLE_SSL_INVALIDCERTSTATUS:
      return "ssl_invalidcertstatus";
#endif
#if LIBCURL_VERSION_NUM >= 0x073100 /* 7.49.0 */
    case CURLE_HTTP2_STREAM:
      return "http2_stream";
#endif
#if LIBCURL_VERSION_NUM >= 0x073B00 /* 7.59.0 */
    case CURLE_RECURSIVE_API_CALL:
      return "recursive_api_call";
#endif
#if LIBCURL_VERSION_NUM >= 0x074200 /* 7.66.0 */
    case CURLE_AUTH_ERROR:
      return "auth_error";
#endif
#if LIBCURL_VERSION_NUM >= 0x074400 /* 7.68.0 */
    case CURLE_HTTP3:
      return "http3";
#endif
#if LIBCURL_VERSION_NUM >= 0x074900 /* 7.73.0 */
    case CURLE_PROXY:
      return "proxy";
#endif
#if LIBCURL_VERSION_NUM >= 0x074D00 /* 7.77.0 */
    case CURLE_SSL_CLIENTCERT:
      return "ssl_clientcert";
#endif
#if LIBCURL_VERSION_NUM >= 0x074500 /* 7.69.0 */
    case CURLE_QUIC_CONNECT_ERROR:
      return "quic_connect_error";
#endif
#if LIBCURL_VERSION_NUM >= 0x075400 /* 7.84.0 */
    case CURLE_UNRECOVERABLE_POLL:
      return "unrecoverable_poll";
#endif
#if LIBCURL_VERSION_NUM >= 0x080600 /* 8.6.0 */
    case CURLE_TOO_LARGE:
      return "too_large";
#endif
#if LIBCURL_VERSION_NUM >= 0x080800 /* 8.8.0 */
    case CURLE_ECH_REQUIRED:
      return "ech_required";
#endif
    case CURL_LAST:
      return "curl_last";
    default:
      return "unknown_error";
  }
}

static void check_multi_info(GlobalInfo *global);
/* Lets the compiler check fail_conn's format strings against their
 * arguments, as it does printf's. */
#ifdef __GNUC__
#define KATIPO_PRINTF(fmt, args) __attribute__((format(printf, fmt, args)))
#else
#define KATIPO_PRINTF(fmt, args)
#endif

static void fail_conn(ConnInfo *conn, CURLcode code, const char *fmt, ...)
    KATIPO_PRINTF(3, 4);
static void complete_conn(GlobalInfo *global, ConnInfo *conn, CURLcode res);

/* What a body command carries: a chunk of a streamed body, its end, or
 * something the port could not decode. */
typedef enum { BODY_CHUNK, BODY_EOF, BODY_BAD } BodyPart;
static int multi_timer_cb(CURLM *multi, long timeout_ms, void *userp);

/* Allocate, or exit if there is no memory to be had: the port cannot go
 * on without it, and carrying on with a NULL is worse (a NULL POSTFIELDS
 * with a size makes curl read the body from stdin, which is the pipe from
 * Erlang). The worker takes the exit as it takes any port death. */
static void *xmalloc(size_t size) {
  void *p = malloc(size);

  if (p == NULL && size > 0) {
    errx(2, "Could not allocate %zu bytes, exiting!", size);
  }
  return p;
}

static void *xcalloc(size_t n, size_t size) {
  void *p = calloc(n, size);

  if (p == NULL) {
    errx(2, "Could not allocate %zu bytes, exiting!", n * size);
  }
  return p;
}

static struct curl_slist *xslist_append(struct curl_slist *list,
                                        const char *s) {
  struct curl_slist *appended = curl_slist_append(list, s);

  if (appended == NULL) {
    errx(2, "curl_slist_append failed, exiting!");
  }
  return appended;
}

/* Die if we get a bad CURLMcode somewhere */
static void mcode_or_die(const char *where, CURLMcode code) {
  if (CURLM_OK != code) {
    if (code == CURLM_BAD_SOCKET) {
      /* TODO: what to do on this error? */
      fprintf(stderr, "ERROR: %s returns %s\n", where, curl_multi_strerror(code));
      return;
    }
    errx(2, "ERROR: %s returns %s\n", where, curl_multi_strerror(code));
  }
}

/* The 4-byte big-endian length that {packet, 4} reads before each frame. */
static void add_frame_len(struct evbuffer *out, size_t len) {
  uint32_t n = htonl((uint32_t)len);

  if (evbuffer_add(out, &n, sizeof(n))) {
    errx(2, "evbuffer_add");
  }
}

/* Size writes to Erlang for the response body just queued, frame_len
 * bytes with its term. libevent writes at most 16 KB to a call, and a
 * pipe holds 64 KB, so a 1 MB body took dozens of writes, each a wakeup
 * of the port and of the VM. Small responses, though, reach the VM best
 * in that even stream: a larger cap for every frame cost them throughput.
 * So the cap follows the body last queued, unless a large one is still
 * waiting to be written, and the pipe grows, where Linux allows it, once
 * the first large one is queued. Not before: an unprivileged user's pipes
 * share a budget (pipe-user-pages-soft), and once it is spent every new
 * pipe the user opens is small. */
static void size_writes(GlobalInfo *global, size_t frame_len) {
  if (frame_len < LARGE_FRAME) {
    if (evbuffer_get_length(bufferevent_get_output(global->to_erlang)) <
        LARGE_FRAME) {
      (void)bufferevent_set_max_single_write(global->to_erlang, SMALL_WRITE);
    }
    return;
  }
#ifdef __linux__
  if (!global->pipe_grown) {
    evutil_socket_t fd = bufferevent_getfd(global->to_erlang);

    global->pipe_grown = 1;
    if (fd >= 0) {
      (void)fcntl(fd, F_SETPIPE_SZ, LARGE_PIPE); /* best effort */
    }
  }
#endif
  (void)bufferevent_set_max_single_write(global->to_erlang, LARGE_WRITE);
}

static void send_to_erlang(GlobalInfo *global, char *buffer, size_t buffer_len) {
  struct evbuffer *out = bufferevent_get_output(global->to_erlang);

  add_frame_len(out, buffer_len);
  if (evbuffer_add(out, buffer, buffer_len)) {
    errx(2, "evbuffer_add");
  }
}

/* "HTTP/1.1 200 OK", "HTTP/2 200", or NCSA 1.5's "HTTP 200": header names
 * cannot contain '/' or ' ', so this prefix tells a status line from a
 * header (or a chunked trailer). */
static int is_status_line(const char *header, size_t len) {
  return len > 5 && memcmp(header, "HTTP", 4) == 0 &&
         (header[4] == '/' || header[4] == ' ') &&
         header[5] >= '0' && header[5] <= '9';
}

/* A status line whose code is 1xx: the first digit after the space that
 * follows the protocol version. */
static int is_interim_status_line(const char *header, size_t len) {
  const char *space = memchr(header + 4, ' ', len - 4);

  return space != NULL && space + 1 < header + len && space[1] == '1';
}

/* [{Name, Seconds}] for the seven timings. Encoded term by term:
 * ei_x_format parses its format string on every call, which cost more
 * than all the rest of a response's encoding. */
static void encode_metrics(ei_x_buff *result, ConnInfo *conn) {
  const struct {
    const char *name;
    double value;
  } metrics[] = {
    { "total_time", conn->total_time },
    { "namelookup_time", conn->namelookup_time },
    { "connect_time", conn->connect_time },
    { "appconnect_time", conn->appconnect_time },
    { "pretransfer_time", conn->pretransfer_time },
    { "redirect_time", conn->redirect_time },
    { "starttransfer_time", conn->starttransfer_time },
  };
  const int n = (int)(sizeof(metrics) / sizeof(metrics[0]));

  if (ei_x_encode_list_header(result, n)) {
    errx(2, "Failed to encode metrics");
  }
  for (int i = 0; i < n; i++) {
    if (ei_x_encode_tuple_header(result, 2) ||
        ei_x_encode_atom(result, metrics[i].name) ||
        ei_x_encode_double(result, metrics[i].value)) {
      errx(2, "Failed to encode metrics");
    }
  }
  if (ei_x_encode_empty_list(result)) {
    errx(2, "Failed to encode metrics");
  }
}

static void encode_cookies(ei_x_buff *result, ConnInfo *conn) {
  struct curl_slist *cookies = NULL;
  struct curl_slist *nc = NULL;
  int num_cookies = 0;

  curl_easy_getinfo(conn->easy, CURLINFO_COOKIELIST, &cookies);
  nc = cookies;
  while (nc) {
    nc = nc->next;
    num_cookies++;
  }

  if (num_cookies > 0) {
    if (ei_x_encode_list_header(result, num_cookies)) {
      errx(2, "Failed to encode cookies");
    }
  }

  nc = cookies;
  while (nc) {
    if (ei_x_encode_binary(result, nc->data, strlen(nc->data))) {
      errx(2, "Failed to encode cookies");
    }
    nc = nc->next;
  }

  if (ei_x_encode_empty_list(result)) {
    errx(2, "Failed to encode cookies");
  }
  curl_slist_free_all(cookies);
}

static void encode_headers(ei_x_buff *result, ConnInfo *conn) {
  /* A zero-length list header is itself the empty list, so only a
   * non-empty list gets one before its tail. */
  if (conn->num_headers > 0 &&
      (ei_x_encode_list_header(result, conn->num_headers) ||
       ei_x_append_buf(result, conn->resp_headers.buff, conn->resp_headers.index))) {
    errx(2, "Failed to encode headers");
  }
  if (ei_x_encode_empty_list(result)) {
    errx(2, "Failed to encode headers");
  }
}

/* Start a {Tag, {{Pid, Ref}, Payload}} message -- the envelope every
 * message to Erlang shares; the caller appends the payload term. */
static void begin_msg(ei_x_buff *result, const char *tag,
                      erlang_pid *pid, erlang_ref *ref) {
  if (ei_x_new_with_version(result) ||
      ei_x_encode_tuple_header(result, 2) ||
      ei_x_encode_atom(result, tag) ||
      ei_x_encode_tuple_header(result, 2) ||
      ei_x_encode_tuple_header(result, 2) ||
      ei_x_encode_pid(result, pid) ||
      ei_x_encode_ref(result, ref)) {
    errx(2, "Failed to encode %s message envelope", tag);
  }
}

/* Start a body frame: the frame length, then the term, whose body element
 * is an empty-binary placeholder. The caller appends the body's raw bytes
 * straight after the term, so they are never copied into the ei buffer, and
 * since binary_to_term never sees them the worker takes the body as a
 * sub-binary of the frame instead of a copy (katipo_worker:decode/1). */
static void begin_body_frame(struct evbuffer *out, ei_x_buff *term,
                             size_t body_len) {
  add_frame_len(out, term->index + body_len);
  if (evbuffer_add(out, term->buff, term->index)) {
    errx(2, "evbuffer_add");
  }
}

/* {ok, {{Pid, Ref}, {Status, Headers, CookieJar, Body, Metrics}}}, as a
 * body frame. The body is not copied: its evbuffer chains are moved into the
 * output after the term, so libevent owns and frees them. The whole frame is
 * appended in this one callback, so no other frame can land inside it. See
 * formal/KatipoBodyHandoff.tla. */
static void send_ok_to_erlang(ConnInfo *conn) {
  ei_x_buff msg;
  struct evbuffer *out = bufferevent_get_output(conn->global->to_erlang);

  begin_msg(&msg, "ok", conn->pid, conn->ref);
  if (ei_x_encode_tuple_header(&msg, 5) ||
      ei_x_encode_long(&msg, conn->response_code)) {
    errx(2, "Failed to encode ok message");
  }

  encode_headers(&msg, conn);

  encode_cookies(&msg, conn);

  if (ei_x_encode_binary(&msg, "", 0)) {
    errx(2, "Failed to encode ok message");
  }

  encode_metrics(&msg, conn);

  size_t body_len = evbuffer_get_length(conn->body);

  begin_body_frame(out, &msg, body_len);
  if (evbuffer_add_buffer(out, conn->body)) {
    errx(2, "evbuffer_add_buffer");
  }
  size_writes(conn->global, msg.index + body_len);
  ei_x_free(&msg);
}

/* Streaming: {headers, {Pid, Ref}, {Status, Headers}} -- sent once, before
 * the first chunk (or before done, for a bodyless response). */
static void send_headers_to_erlang(ConnInfo *conn) {
  ei_x_buff result;

  /* Already fetched when we get here via check_multi_info (bodyless
   * response); fetch for the usual first-body-byte path. */
  if (conn->response_code == 0) {
    curl_easy_getinfo(conn->easy, CURLINFO_RESPONSE_CODE, &conn->response_code);
  }

  begin_msg(&result, "headers", conn->pid, conn->ref);
  if (ei_x_encode_tuple_header(&result, 2) ||
      ei_x_encode_long(&result, conn->response_code)) {
    errx(2, "Failed to encode headers message");
  }

  encode_headers(&result, conn);

  send_to_erlang(conn->global, result.buff, result.index);
  ei_x_free(&result);
  conn->headers_sent = 1;
}

/* Streaming: {chunk, {{Pid, Ref}, Body}}, as a body frame -- one per write
 * callback. This is the per-16KB hot path, so the payload is written to the
 * pipe straight from curl's buffer instead of being copied into the ei
 * buffer first. */
static void send_chunk_to_erlang(ConnInfo *conn, void *data, size_t len) {
  ei_x_buff prefix;
  struct evbuffer *out = bufferevent_get_output(conn->global->to_erlang);

  begin_msg(&prefix, "chunk", conn->pid, conn->ref);
  if (ei_x_encode_binary(&prefix, "", 0)) {
    errx(2, "Failed to encode chunk message");
  }

  begin_body_frame(out, &prefix, len);
  if (evbuffer_add(out, data, len)) {
    errx(2, "evbuffer_add");
  }
  size_writes(conn->global, prefix.index + len);
  ei_x_free(&prefix);
}

/* Streaming: {done, {Pid, Ref}, {Status, CookieJar, Metrics}} -- terminal. */
static void send_done_to_erlang(ConnInfo *conn) {
  ei_x_buff result;

  begin_msg(&result, "done", conn->pid, conn->ref);
  if (ei_x_encode_tuple_header(&result, 3) ||
      ei_x_encode_long(&result, conn->response_code)) {
    errx(2, "Failed to encode done message");
  }

  encode_cookies(&result, conn);

  encode_metrics(&result, conn);

  send_to_erlang(conn->global, result.buff, result.index);
  ei_x_free(&result);
}

static void send_error_to_erlang(CURLcode curl_code, ConnInfo *conn) {
  ei_x_buff result;
  size_t error_msg_len;
  const char *error_code;
  const char *error_msg;

  error_code = curl_error_code(curl_code);
  /* The port's own reason for failing the transfer, else ERRORBUFFER if
   * available, else curl_easy_strerror. */
  error_msg = conn->fail_code != CURLE_OK ? conn->fail_msg
              : conn->error[0] ? conn->error
              : curl_easy_strerror(curl_code);
  error_msg_len = strlen(error_msg);

  begin_msg(&result, "error", conn->pid, conn->ref);
  if (ei_x_encode_tuple_header(&result, 3) ||
      ei_x_encode_atom(&result, error_code) ||
      ei_x_encode_binary(&result, error_msg, error_msg_len)) {
    errx(2, "Failed to encode result");
  }

  encode_metrics(&result, conn);

  send_to_erlang(conn->global, result.buff, result.index);
  ei_x_free(&result);
}

/* Streaming body: {demand, {{Pid, Ref}, []}} -- send the next chunk. */
static void send_demand_to_erlang(ConnInfo *conn) {
  ei_x_buff result;

  begin_msg(&result, "demand", conn->pid, conn->ref);
  if (ei_x_encode_empty_list(&result)) {
    errx(2, "Failed to encode demand message");
  }
  send_to_erlang(conn->global, result.buff, result.index);
  ei_x_free(&result);
}

/* A ref's bucket: FNV-1a over its id words, which are what tell one ref
 * from another made by the same node. */
static ConnInfo **ref_bucket(GlobalInfo *global, const erlang_ref *ref) {
  uint64_t h = 14695981039346656037ULL;
  int words = ref->len;

  if (words > (int)(sizeof(ref->n) / sizeof(ref->n[0]))) {
    words = (int)(sizeof(ref->n) / sizeof(ref->n[0]));
  }
  /* ei_cmp_refs takes missing words for zeros, so leave out zeros at the
   * end: refs it finds equal must share a bucket. */
  while (words > 0 && ref->n[words - 1] == 0) {
    words--;
  }
  for (int i = 0; i < words; i++) {
    h = (h ^ ref->n[i]) * 1099511628211ULL;
  }
  return &global->buckets[(size_t)(h ^ (h >> 32)) & (global->nbuckets - 1)];
}

static void hash_conn(GlobalInfo *global, ConnInfo *conn) {
  ConnInfo **bucket = ref_bucket(global, conn->ref);

  conn->hnext = *bucket;
  *bucket = conn;
}

/* Make n buckets, and rehash every transfer into them. */
static void resize_buckets(GlobalInfo *global, size_t n) {
  ConnInfo **old = global->buckets;
  size_t oldn = global->nbuckets;

  global->buckets = xcalloc(n, sizeof(*global->buckets));
  global->nbuckets = n;
  for (size_t i = 0; i < oldn; i++) {
    for (ConnInfo *conn = old[i], *next; conn != NULL; conn = next) {
      next = conn->hnext;
      hash_conn(global, conn);
    }
  }
  free(old);
}

/* Once conn->ref is set. */
static void register_conn(GlobalInfo *global, ConnInfo *conn) {
  if (global->nconns >= global->nbuckets) {
    resize_buckets(global, global->nbuckets * 2);
  }
  hash_conn(global, conn);
  global->nconns++;
}

/* A walk of conn's bucket, which holds about one transfer. */
static void unlink_conn(GlobalInfo *global, ConnInfo *conn) {
  for (ConnInfo **p = ref_bucket(global, conn->ref); *p != NULL;
       p = &(*p)->hnext) {
    if (*p == conn) {
      *p = conn->hnext;
      global->nconns--;
      return;
    }
  }
}

/* Remove a transfer from the multi handle and free everything it owns.
 * Shared by normal completion and cancellation. */
static void free_conn(GlobalInfo *global, ConnInfo *conn) {
  unlink_conn(global, conn);
  curl_multi_remove_handle(global->multi, conn->easy);
  free(conn->url);
  free(conn->pid);
  free(conn->ref);
  evbuffer_free(conn->body);
  free(conn->post_data);
  free(conn->upload_path);
  if (conn->upload_fd >= 0) {
    close(conn->upload_fd);
  }
  if (conn->upload_buf != NULL) {
    evbuffer_free(conn->upload_buf);
  }
  curl_slist_free_all(conn->req_cookies);
  curl_slist_free_all(conn->req_headers);
  ei_x_free(&conn->resp_headers);
  curl_easy_cleanup(conn->easy);
  free(conn);
}

/* The in-flight transfer matching the {pid, ref} identity, or NULL if it
 * already completed or was cancelled. */
static ConnInfo *find_conn(GlobalInfo *global, erlang_pid *pid,
                           erlang_ref *ref) {
  for (ConnInfo *conn = *ref_bucket(global, ref); conn; conn = conn->hnext) {
    if (ei_cmp_refs(conn->ref, ref) == 0 && ei_cmp_pids(conn->pid, pid) == 0) {
      return conn;
    }
  }
  return NULL;
}

/* Abort the in-flight transfer matching {pid, ref}, if we still have it. No
 * response is sent to Erlang -- the request is simply dropped. A no-op if the
 * request already completed. */
static void cancel_conn(GlobalInfo *global, erlang_pid *pid, erlang_ref *ref) {
  ConnInfo *conn = find_conn(global, pid, ref);
  if (conn) {
    free_conn(global, conn);
  }
}

/* Resume a transfer once flow_conn or body_conn has cleared paused or
 * upload_paused. curl_easy_pause sets both directions at once, so the mask
 * keeps paused whichever still waits. curl may call write_cb or
 * read_stream_cb inside it, and check_multi_info may free conn. If one of
 * those fails the transfer (write_cb over max_body_size), curl_easy_pause
 * returns the error without arming the transfer again, so nothing would
 * end it until timeout_ms: it is completed here instead. */
static void resume_conn(GlobalInfo *global, ConnInfo *conn) {
  CURLMcode rc;
  CURLcode res;

  res = curl_easy_pause(conn->easy, (conn->paused ? CURLPAUSE_RECV : 0) |
                                        (conn->upload_paused ? CURLPAUSE_SEND : 0));
  if (res != CURLE_OK) {
    complete_conn(global, conn, res);
    return;
  }
  /* Kick the multi so the transfer moves on promptly. */
  rc = curl_multi_socket_action(global->multi, CURL_SOCKET_TIMEOUT, 0,
                                &global->still_running);
  mcode_or_die("resume_conn: curl_multi_socket_action", rc);
  check_multi_info(global);
}

/* Grant n more chunk credits to the streaming transfer matching {pid, ref}
 * and resume it if it was paused waiting for credits. A no-op if the
 * transfer is gone (completed/cancelled) or was started unbounded. */
static void flow_conn(GlobalInfo *global, erlang_pid *pid, erlang_ref *ref,
                      long n) {
  ConnInfo *conn = find_conn(global, pid, ref);

  if (conn == NULL || conn->window < 0 || n <= 0) {
    return;
  }
  /* Credits first: curl may invoke write_cb synchronously inside
   * curl_easy_pause to flush the buffer it held while paused. */
  /* Grants accumulate while a consumer runs ahead; saturate rather than
   * overflow. */
  conn->window = n > LONG_MAX - conn->window ? LONG_MAX : conn->window + n;
  if (conn->paused) {
    conn->paused = 0;
    resume_conn(global, conn);
  }
}

/* Report a finished transfer to Erlang and free it: the buffered response,
 * the streaming terminal (with any headers message still owed), or the
 * error. Split out of check_multi_info so the fuzz targets can finish a
 * transfer without running one. */
static void complete_conn(GlobalInfo *global, ConnInfo *conn, CURLcode res) {
  CURL *easy = conn->easy;

  curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &conn->response_code);
  curl_easy_getinfo(easy, CURLINFO_TOTAL_TIME, &conn->total_time);
  curl_easy_getinfo(easy, CURLINFO_NAMELOOKUP_TIME, &conn->namelookup_time);
  curl_easy_getinfo(easy, CURLINFO_CONNECT_TIME, &conn->connect_time);
  curl_easy_getinfo(easy, CURLINFO_APPCONNECT_TIME, &conn->appconnect_time);
  curl_easy_getinfo(easy, CURLINFO_PRETRANSFER_TIME, &conn->pretransfer_time);
  curl_easy_getinfo(easy, CURLINFO_REDIRECT_TIME, &conn->redirect_time);
  curl_easy_getinfo(easy, CURLINFO_STARTTRANSFER_TIME, &conn->starttransfer_time);

  /* Even if curl finished: whatever it sent is not the body asked for. */
  if (conn->fail_code != CURLE_OK) {
    res = conn->fail_code;
  }
  if (res == CURLE_OK) {
    if (conn->stream) {
      /* A bodyless response never entered write_cb, so the headers
       * message may still be owed before the terminal done. */
      if (!conn->headers_sent) {
        send_headers_to_erlang(conn);
      }
      send_done_to_erlang(conn);
    } else {
      send_ok_to_erlang(conn);
    }
  } else {
    send_error_to_erlang(res, conn);
  }

  free_conn(global, conn);
}

/* Buffer the next chunk of a streamed body, or its end, for the transfer
 * matching {pid, ref}, and resume the upload if it was waiting. The port,
 * not curl, holds the body to its declared length: curl before 8.7 would
 * put the excess on the wire after the body, or leave the server waiting
 * for the rest. A no-op if the transfer is gone or does not stream its
 * body, and after eof or a failure: a chunk after eof is no part of the
 * body. */
static void body_conn(GlobalInfo *global, erlang_pid *pid, erlang_ref *ref,
                      BodyPart part, const char *data, size_t len) {
  ConnInfo *conn = find_conn(global, pid, ref);

  if (conn == NULL || !conn->upload_stream || conn->upload_eof ||
      conn->fail_code != CURLE_OK) {
    return;
  }
  /* State first: curl may call read_stream_cb synchronously inside
   * curl_easy_pause. An empty chunk buffers nothing, so the resumed read
   * demands again. */
  if (part == BODY_BAD) {
    fail_conn(conn, CURLE_READ_ERROR, "Couldn't decode a body chunk");
  } else if (part == BODY_EOF) {
    conn->upload_eof = 1;
    if (conn->upload_size >= 0 && conn->upload_pos < conn->upload_size) {
      fail_conn(conn, CURLE_READ_ERROR,
                  "Body ended after %" CURL_FORMAT_CURL_OFF_T
                  " of its declared %" CURL_FORMAT_CURL_OFF_T " bytes",
                  conn->upload_pos, conn->upload_size);
    }
  } else if (conn->upload_size >= 0 &&
             (curl_off_t)len > conn->upload_size - conn->upload_pos) {
    fail_conn(conn, CURLE_READ_ERROR,
                "Body longer than its declared %" CURL_FORMAT_CURL_OFF_T " bytes",
                conn->upload_size);
  } else {
    if (len > 0 && evbuffer_add(conn->upload_buf, data, len)) {
      errx(2, "evbuffer_add");
    }
    conn->upload_pos += (curl_off_t)len;
  }
  conn->demanded = 0;
  if (conn->upload_paused) {
    conn->upload_paused = 0;
    resume_conn(global, conn);
  }
}

static void check_multi_info(GlobalInfo *global) {
  CURLMsg *msg;
  int msgs_left;
  ConnInfo *conn;

  while ((msg = curl_multi_info_read(global->multi, &msgs_left))) {
    if (msg->msg == CURLMSG_DONE) {
      curl_easy_getinfo(msg->easy_handle, CURLINFO_PRIVATE, &conn);
      complete_conn(global, conn, msg->data.result);
    }
  }
}

/* curl only calls multi_timer_cb when its next deadline changes. If the
 * timer fired before that deadline, curl found nothing due and, its deadline
 * unchanged, asks for no new timer, so none is pending and the transfers'
 * timeouts would wait for socket activity. Arm one for whatever curl still
 * has due. Early fires happen even with the cache refreshed: libevent reads
 * a coarser clock than curl, so this is what keeps the timer armed. */
static void rearm_if_early(GlobalInfo *global) {
  long timeout_ms;

  if (!evtimer_pending(global->timer_event, NULL) &&
      curl_multi_timeout(global->multi, &timeout_ms) == CURLM_OK &&
      timeout_ms >= 0) {
    multi_timer_cb(global->multi, timeout_ms, global);
  }
}

static void timer_cb(int fd, short kind, void *userp) {
  GlobalInfo *global = (GlobalInfo *)userp;
  CURLMcode rc;
  (void)fd;
  (void)kind;

  rc = curl_multi_socket_action(global->multi, CURL_SOCKET_TIMEOUT, 0,
                                &global->still_running);
  mcode_or_die("timer_cb: curl_multi_socket_action", rc);
  check_multi_info(global);
  rearm_if_early(global);
}

static void event_cb(int fd, short kind, void *userp) {
  GlobalInfo *global = (GlobalInfo *)userp;
  CURLMcode rc;

  int action = (kind & EV_READ ? CURL_CSELECT_IN : 0) |
               (kind & EV_WRITE ? CURL_CSELECT_OUT : 0);

  rc = curl_multi_socket_action(global->multi, fd, action,
                                &global->still_running);
  mcode_or_die("event_cb: curl_multi_socket_action", rc);

  check_multi_info(global);
}

static void setsock(SockInfo *f, curl_socket_t s, CURL *e, int act,
                    GlobalInfo *global) {
  int kind = (act & CURL_POLL_IN ? EV_READ : 0) |
             (act & CURL_POLL_OUT ? EV_WRITE : 0) | EV_PERSIST;

  f->sockfd = s;
  f->action = act;
  f->easy = e;
  if (f->evset)
    event_free(f->ev);
  f->ev = event_new(global->evbase, f->sockfd, kind, event_cb, global);
  if (f->ev == NULL) {
    errx(2, "event_new failed, exiting!");
  }
  f->evset = 1;
  event_add(f->ev, NULL);
}

static void addsock(curl_socket_t s, CURL *easy, int action,
                    GlobalInfo *global) {
  SockInfo *fdp = xcalloc(1, sizeof(*fdp));

  fdp->global = global;
  setsock(fdp, s, easy, action, global);
  curl_multi_assign(global->multi, s, fdp);
}

static void remsock(SockInfo *f) {
  if (f) {
    if (f->evset)
      event_free(f->ev);
    free(f);
  }
}

static int sock_cb(CURL *e, curl_socket_t s, int what, void *cbp, void *sockp) {
  GlobalInfo *global = (GlobalInfo *)cbp;
  SockInfo *fdp = (SockInfo *)sockp;

  if (what == CURL_POLL_REMOVE) {
    remsock(fdp);
  } else {
    if (!fdp) {
      addsock(s, e, what, global);
    } else {
      setsock(fdp, s, e, what, global);
    }
  }
  return 0;
}

static int multi_timer_cb(CURLM *multi, long timeout_ms, void *userp) {
  GlobalInfo *global = (GlobalInfo *)userp;
  struct timeval timeout;
  (void)multi; /* unused */

  if (timeout_ms < 0) {
    /* No timeouts left: curl asks for the timer to be removed. */
    evtimer_del(global->timer_event);
    return 0;
  }
  timeout.tv_sec = timeout_ms / 1000;
  timeout.tv_usec = (timeout_ms % 1000) * 1000;
  /* curl counts timeout_ms from now, but libevent adds it to the time it
   * cached when this loop iteration began, so after a long callback (many
   * transfers completing at once) the timer would fire early by however
   * long the callback ran. Refreshing the cache removes that error; the
   * clock difference that remains is left to rearm_if_early. */
  event_base_update_cache_time(global->evbase);
  evtimer_add(global->timer_event, &timeout);
  return 0;
}

/* Whether realsize more bytes take the body past max_body_size. The bytes
 * are decoded, and only the final response's body reaches write_cb, so
 * neither a HEAD's nor a redirect's Content-Length counts, unlike curl's
 * MAXFILESIZE. At the first bytes, a Content-Length over the limit fails
 * at once rather than once that much has arrived, unless the body is
 * encoded, when the Content-Length is not the decoded size. */
static int body_too_large(ConnInfo *conn, size_t realsize) {
  curl_off_t length;

  if (conn->body_size == 0 && !conn->encoded &&
      curl_easy_getinfo(conn->easy, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T, &length) == CURLE_OK &&
      length > conn->max_body_size) {
    return 1;
  }
  conn->body_size += (curl_off_t)realsize;
  return conn->body_size > conn->max_body_size;
}

static size_t write_cb(void *ptr, size_t size, size_t nmemb, void *data) {
  size_t realsize = size * nmemb;
  ConnInfo *conn = (ConnInfo *)data;

  if (conn->stream && conn->window == 0) {
    /* Out of credits: pause the transfer. curl keeps this buffer and
     * re-delivers it after CURLPAUSE_CONT, so nothing is sent or counted
     * now. Pausing stops socket reads, so backpressure reaches the
     * server via TCP or the HTTP/2/3 stream window. */
    conn->paused = 1;
    return CURL_WRITEFUNC_PAUSE;
  }

  if (conn->body_limited && body_too_large(conn, realsize)) {
    fail_conn(conn, CURLE_FILESIZE_EXCEEDED,
              "Response body exceeds max_body_size (%" CURL_FORMAT_CURL_OFF_T " bytes)",
              conn->max_body_size);
    return 0; /* short: curl aborts the transfer */
  }

  /* Streaming transfers forward body bytes as they arrive instead of
   * buffering them; the headers message goes out once, before the first
   * chunk (by which point header_cb has seen the final response's header
   * block, including after redirects). */
  if (conn->stream) {
    if (!conn->headers_sent) {
      send_headers_to_erlang(conn);
    }
    send_chunk_to_erlang(conn, ptr, realsize);
    if (conn->window > 0) {
      conn->window--;
    }
    return realsize;
  }

  /* Returning short fails the transfer with CURLE_WRITE_ERROR. */
  if (evbuffer_get_length(conn->body) + realsize > MAX_BUFFERED_BODY ||
      evbuffer_add(conn->body, ptr, realsize)) {
    return 0;
  }

  return realsize;
}

static size_t header_cb(void *ptr, size_t size, size_t nmemb, void *data) {
  size_t realsize = size * nmemb;
  ConnInfo *conn = (ConnInfo *)data;

  // Headers end with \r\n (CRLF). Strip trailing whitespace to get clean header.
  // Modern curl normalizes HTTP/2 and HTTP/3 headers to HTTP/1.x style with \r\n.
  // Each header is encoded as it arrives, so sending them is one append.
  size_t header_len = realsize;
  const char *src = (const char *)ptr;
  while (header_len > 0 && (src[header_len - 1] == '\r' || src[header_len - 1] == '\n')) {
    header_len--;
  }
  if (header_len == 0) {
    /* The blank line ending a header block. */
    if (!conn->interim) {
      conn->headers_ended = 1;
    }
    return realsize;
  }
  if (is_status_line(src, header_len)) {
    if (conn->num_headers > 0) {
      /* A new response (after a redirect or 1xx): start over. */
      conn->resp_headers.index = 0;
      conn->num_headers = 0;
    }
    conn->interim = is_interim_status_line(src, header_len);
    conn->headers_ended = 0;
    conn->encoded = 0;
  } else if (conn->headers_ended) {
    /* A trailer (chunked or HTTP/2 and 3). Streaming has already sent the
     * headers by the time one arrives, so trailers are dropped in both
     * modes rather than merged into the headers when buffered: RFC 9110
     * 6.5.1 forbids merging them unless each field allows it. */
    return realsize;
  }
  if (conn->decode && header_len > 17 && strncasecmp(src, "Content-Encoding:", 17) == 0) {
    conn->encoded = 1;
  }
  /* Returning short fails just this transfer, with CURLE_WRITE_ERROR. */
  if (header_len > INT_MAX ||
      ei_x_encode_binary(&conn->resp_headers, src, (int)header_len)) {
    return 0;
  }
  /* RFC 9110 5.5: a recipient of CR, LF or NUL within a field value must
   * reject the message or replace each with SP. Newer libcurl rejects
   * them; older versions (8.5, for one) pass a bare CR through, so replace
   * whatever arrives, in the copy just encoded. */
  {
    char *copy = conn->resp_headers.buff + conn->resp_headers.index - header_len;
    for (size_t i = 0; i < header_len; i++) {
      if (copy[i] == '\r' || copy[i] == '\n' || copy[i] == '\0') {
        copy[i] = ' ';
      }
    }
  }
  conn->num_headers++;
  return realsize;
}

/* Fail the transfer with code, unless it has failed already. See
 * fail_code. */
static void fail_conn(ConnInfo *conn, CURLcode code, const char *fmt, ...) {
  va_list ap;

  if (conn->fail_code != CURLE_OK) {
    return;
  }
  conn->fail_code = code;
  va_start(ap, fmt);
  vsnprintf(conn->fail_msg, sizeof(conn->fail_msg), fmt, ap);
  va_end(ap);
}

/* body => {file, Path}: take the file's size, for Content-Length, when
 * the request is made. stat, unlike open, cannot block on a fifo. As
 * curl's file:// reports a file it cannot read. */
static int stat_upload(ConnInfo *conn) {
  struct stat st;

  if (stat(conn->upload_path, &st) != 0) {
    fail_conn(conn, CURLE_FILE_COULDNT_READ_FILE, "Couldn't open %s: %s",
                conn->upload_path, strerror(errno));
    return 0;
  }
  if (!S_ISREG(st.st_mode)) {
    fail_conn(conn, CURLE_FILE_COULDNT_READ_FILE,
                "Couldn't open %s: not a regular file", conn->upload_path);
    return 0;
  }
  conn->upload_size = (curl_off_t)st.st_size;
  return 1;
}

/* Open the file on curl's first read or seek. It may have been replaced
 * since stat_upload, so open it without blocking (a fifo would block the
 * port's one thread until a writer came) or becoming the port's
 * controlling terminal (a tty), then check it is still a regular file, for
 * which O_NONBLOCK makes no difference. */
static int open_upload(ConnInfo *conn) {
  struct stat st;

  conn->upload_fd = open(conn->upload_path, O_RDONLY | O_NONBLOCK | O_NOCTTY);
  if (conn->upload_fd < 0 || fstat(conn->upload_fd, &st) != 0) {
    fail_conn(conn, CURLE_FILE_COULDNT_READ_FILE, "Couldn't open %s: %s",
                conn->upload_path, strerror(errno));
    return 0;
  }
  if (!S_ISREG(st.st_mode)) {
    fail_conn(conn, CURLE_FILE_COULDNT_READ_FILE,
                "Couldn't open %s: not a regular file", conn->upload_path);
    return 0;
  }
  return 1;
}

/* Send the size the request declared: no more if the file has grown
 * since, which curl before 8.7 would put on the wire past the body, and
 * fail if it has shrunk, which would leave the server waiting. */
static size_t read_cb(char *buffer, size_t size, size_t nitems, void *data) {
  ConnInfo *conn = (ConnInfo *)data;
  curl_off_t left = conn->upload_size - conn->upload_pos;
  size_t want = size * nitems;
  ssize_t n;

  if (conn->fail_code != CURLE_OK ||
      (conn->upload_fd < 0 && !open_upload(conn))) {
    return CURL_READFUNC_ABORT;
  }
  if ((curl_off_t)want > left) {
    want = (size_t)left;
  }
  if (want == 0) {
    return 0;
  }
  do {
    n = read(conn->upload_fd, buffer, want);
  } while (n < 0 && errno == EINTR);
  if (n <= 0) {
    if (n < 0) {
      fail_conn(conn, CURLE_READ_ERROR, "Couldn't read %s: %s",
                  conn->upload_path, strerror(errno));
    } else {
      fail_conn(conn, CURLE_READ_ERROR, "%s shrank while it was being sent",
                  conn->upload_path);
    }
    return CURL_READFUNC_ABORT;
  }
  conn->upload_pos += n;
  return (size_t)n;
}

static int seek_cb(void *data, curl_off_t offset, int origin) {
  ConnInfo *conn = (ConnInfo *)data;
  off_t pos;

  if (conn->upload_fd < 0 && !open_upload(conn)) {
    return CURL_SEEKFUNC_FAIL;
  }
  pos = lseek(conn->upload_fd, (off_t)offset, origin);
  if (pos < 0) {
    return CURL_SEEKFUNC_FAIL;
  }
  conn->upload_pos = (curl_off_t)pos;
  return CURL_SEEKFUNC_OK;
}

/* body => {stream, _}: hand curl what the caller has sent. With nothing
 * buffered, ask the caller for more (once until it answers) and pause.
 * curl reads no further than a declared length, so it never finds the
 * buffer empty once the length is all in. */
static size_t read_stream_cb(char *buffer, size_t size, size_t nitems, void *data) {
  ConnInfo *conn = (ConnInfo *)data;
  int n;

  if (conn->fail_code != CURLE_OK) {
    return CURL_READFUNC_ABORT;
  }
  n = evbuffer_remove(conn->upload_buf, buffer, size * nitems);
  if (n < 0) {
    return CURL_READFUNC_ABORT;
  }
  if (n > 0 || conn->upload_eof) {
    return (size_t)n;
  }
  if (!conn->demanded) {
    conn->demanded = 1;
    send_demand_to_erlang(conn);
  }
  conn->upload_paused = 1;
  return CURL_READFUNC_PAUSE;
}

/* A streamed body is gone once sent, so anything that must send it again
 * fails with send_fail_rewind: a redirect, an auth retry, or curl's retry
 * on a reused connection the server had closed. The port names the error
 * itself, as curl reports a refused rewind as send_fail_rewind or
 * read_error depending on its version. Back to the start before curl has
 * read anything, there is nothing to send again. */
static int seek_stream_cb(void *data, curl_off_t offset, int origin) {
  ConnInfo *conn = (ConnInfo *)data;
  curl_off_t taken = conn->upload_pos - (curl_off_t)evbuffer_get_length(conn->upload_buf);

  if (offset == 0 && origin == SEEK_SET && taken == 0) {
    return CURL_SEEKFUNC_OK;
  }
  fail_conn(conn, CURLE_SEND_FAIL_REWIND, "A streamed body cannot be sent again");
  return CURL_SEEKFUNC_CANTSEEK;
}

/* Whether the request sets the header name, given with its colon. */
static int has_header(const struct curl_slist *list, const char *name) {
  size_t len = strlen(name);

  for (; list != NULL; list = list->next) {
    if (strncasecmp(list->data, name, len) == 0) {
      return 1;
    }
  }
  return 0;
}

static void set_method(long method, ConnInfo *conn) {
  switch (method) {
    case KATIPO_GET:
      /* Named even though GET is curl's default: POSTFIELDS alone would
       * turn a GET with a body into a POST. */
      curl_easy_setopt(conn->easy, CURLOPT_CUSTOMREQUEST, "GET");
      break;
    case KATIPO_POST:
      curl_easy_setopt(conn->easy, CURLOPT_POST, 1L);
      break;
    case KATIPO_PUT:
      curl_easy_setopt(conn->easy, CURLOPT_CUSTOMREQUEST, "PUT");
      break;
    case KATIPO_PATCH:
      curl_easy_setopt(conn->easy, CURLOPT_CUSTOMREQUEST, "PATCH");
      break;
    case KATIPO_HEAD:
      curl_easy_setopt(conn->easy, CURLOPT_CUSTOMREQUEST, "HEAD");
      curl_easy_setopt(conn->easy, CURLOPT_NOBODY, 1L);
      break;
    case KATIPO_DELETE:
      curl_easy_setopt(conn->easy, CURLOPT_CUSTOMREQUEST, "DELETE");
      break;
    case KATIPO_OPTIONS:
      curl_easy_setopt(conn->easy, CURLOPT_CUSTOMREQUEST, "OPTIONS");
      break;
    default:
      errx(2, "Unknown method: '%ld'", method);
  }

  /* Every method but HEAD (rejected with a body by katipo_req) sends its
   * body. POST, PUT and PATCH always declare one, if only Content-Length:
   * 0; GET, DELETE and OPTIONS send an empty body as none at all, so a
   * bodyless request is what it always was. */
  curl_off_t size = conn->upload_path != NULL ? conn->upload_size
                                              : (curl_off_t)conn->post_data_size;
  if (method == KATIPO_HEAD ||
      (!conn->upload_stream && size == 0 && method != KATIPO_POST &&
       method != KATIPO_PUT && method != KATIPO_PATCH)) {
    return;
  }
  if (conn->upload_path != NULL || conn->upload_stream) {
    /* POST semantics with a read callback, as POSTFIELDS gives for a body
     * in memory; CUSTOMREQUEST keeps the method's name. A streamed body's
     * length of -1 sends it chunked (or as HTTP/2 or 3 frames). */
    curl_easy_setopt(conn->easy, CURLOPT_POST, 1L);
    curl_easy_setopt(conn->easy, CURLOPT_POSTFIELDSIZE_LARGE, conn->upload_size);
    curl_easy_setopt(conn->easy, CURLOPT_READFUNCTION,
                     conn->upload_stream ? read_stream_cb : read_cb);
    curl_easy_setopt(conn->easy, CURLOPT_READDATA, conn);
    curl_easy_setopt(conn->easy, CURLOPT_SEEKFUNCTION,
                     conn->upload_stream ? seek_stream_cb : seek_cb);
    curl_easy_setopt(conn->easy, CURLOPT_SEEKDATA, conn);
  } else {
    curl_easy_setopt(conn->easy, CURLOPT_POSTFIELDS, conn->post_data);
    curl_easy_setopt(conn->easy, CURLOPT_POSTFIELDSIZE, conn->post_data_size);
  }
  /* curl handles any POSTFIELDS request as a POST, and on a followed 301,
   * 302 or 303 it drops a POST's body. For POST that is the usual switch to
   * GET; for any other method the CUSTOMREQUEST name survives the redirect,
   * so the method was re-sent without its body. Re-send both. */
  if (method != KATIPO_POST) {
    curl_easy_setopt(conn->easy, CURLOPT_POSTREDIR, (long)CURL_REDIR_POST_ALL);
  }
}

static void free_eopts(EasyOpts *eopts);

/* Takes ownership of url, the lists, the body's buffers, pid and ref. */
static void new_conn(long method, char *url, struct curl_slist *req_headers,
                     struct curl_slist *req_cookies, ReqBody *body,
                     EasyOpts eopts, erlang_pid *pid, erlang_ref *ref,
                     GlobalInfo *global) {
  ConnInfo *conn;
  CURLMcode rc;
  struct curl_slist *nc;

  conn = xcalloc(1, sizeof(*conn));
  /* calloc zero-initializes the struct, so error/num_headers already start
   * empty. */

  conn->easy = curl_easy_init();
  if (!conn->easy) {
    errx(2, "curl_easy_init() failed, exiting!\n");
  }
  conn->body = evbuffer_new();
  if (!conn->body || ei_x_new(&conn->resp_headers)) {
    errx(2, "Failed to allocate response buffers, exiting!\n");
  }
  conn->global = global;
  conn->url = url;
  conn->pid = pid;
  conn->ref = ref;
  register_conn(global, conn);
  conn->req_headers = req_headers;
  conn->req_cookies = req_cookies;
  conn->post_data = body->data;
  conn->post_data_size = body->size;
  conn->stream = eopts.curlopt_stream != 0;
  conn->window = eopts.curlopt_stream_window;
  conn->body_limited = eopts.curlopt_max_body_size >= 0;
  conn->max_body_size = eopts.curlopt_max_body_size;
  conn->decode = eopts.curlopt_decode != 0;
  conn->upload_path = body->path;
  conn->upload_fd = -1;
  if (body->stream) {
    conn->upload_stream = 1;
    conn->upload_size = body->length;
    conn->upload_buf = evbuffer_new();
    if (conn->upload_buf == NULL) {
      errx(2, "Failed to allocate the upload buffer, exiting!\n");
    }
  }
  if (body->path != NULL && !stat_upload(conn)) {
    send_error_to_erlang(conn->fail_code, conn);
    free_eopts(&eopts);
    free_conn(global, conn);
    return;
  }

  #if LIBCURL_VERSION_NUM >= 0x075500 /* 7.85.0 */
    curl_easy_setopt(conn->easy, CURLOPT_PROTOCOLS_STR, "http,https");
  #else
    curl_easy_setopt(conn->easy, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
  #endif
  #if LIBCURL_VERSION_NUM >= 0x075500 /* 7.85.0 */
    curl_easy_setopt(conn->easy, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
  #else
    curl_easy_setopt(conn->easy, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
  #endif
  curl_easy_setopt(conn->easy, CURLOPT_URL, conn->url);
  /* curl holds a body of unknown length behind Expect: 100-continue
   * (HTTP/1.1) until the server answers or a second passes, and with it a
   * streamed body's first demand: send it straight away instead, unless
   * the caller asks for Expect itself. */
  if (conn->upload_stream && !has_header(conn->req_headers, "Expect:")) {
    conn->req_headers = xslist_append(conn->req_headers, "Expect:");
  }
  curl_easy_setopt(conn->easy, CURLOPT_HTTPHEADER, conn->req_headers);
  if (eopts.curlopt_http_version) {
    curl_easy_setopt(conn->easy, CURLOPT_HTTP_VERSION, eopts.curlopt_http_version);
  }
  #if LIBCURL_VERSION_NUM >= 0x072B00 /* Available since 7.43.0 */
  /* Wait for multiplexing opportunity - better HTTP/2 stream reuse */
  curl_easy_setopt(conn->easy, CURLOPT_PIPEWAIT, eopts.curlopt_pipewait);
  #endif
  curl_easy_setopt(conn->easy, CURLOPT_WRITEFUNCTION, write_cb);
  curl_easy_setopt(conn->easy, CURLOPT_WRITEDATA, conn);
  curl_easy_setopt(conn->easy, CURLOPT_HEADERFUNCTION, header_cb);
  curl_easy_setopt(conn->easy, CURLOPT_HEADERDATA, conn);
  curl_easy_setopt(conn->easy, CURLOPT_VERBOSE, eopts.curlopt_verbose);
  curl_easy_setopt(conn->easy, CURLOPT_ERRORBUFFER, conn->error);
  curl_easy_setopt(conn->easy, CURLOPT_PRIVATE, conn);
  /* SIGPIPE is ignored for the whole port (main), so curl need not swap
   * in its own handler around every call it makes for the transfer. Only
   * with an asynchronous resolver: the synchronous one times a lookup out
   * with SIGALRM, which this would turn off. */
  if (global->ver->features & CURL_VERSION_ASYNCHDNS) {
    curl_easy_setopt(conn->easy, CURLOPT_NOSIGNAL, 1L);
  }
  /* decode: curl asks for every encoding it can decode, and decodes the
   * body; otherwise the body is as the server sent it, and any
   * Accept-Encoding is the caller's own. */
  if (eopts.curlopt_decode) {
    curl_easy_setopt(conn->easy, CURLOPT_ACCEPT_ENCODING, "");
  }

  curl_easy_setopt(conn->easy, CURLOPT_CONNECTTIMEOUT_MS,
                   eopts.curlopt_connecttimeout_ms);
  curl_easy_setopt(conn->easy, CURLOPT_FOLLOWLOCATION,
                   eopts.curlopt_followlocation);
  curl_easy_setopt(conn->easy, CURLOPT_SSL_VERIFYHOST,
                   eopts.curlopt_ssl_verifyhost);
  curl_easy_setopt(conn->easy, CURLOPT_SSL_VERIFYPEER,
                   eopts.curlopt_ssl_verifypeer);
  if (eopts.curlopt_sslversion != 0) {
    curl_easy_setopt(conn->easy, CURLOPT_SSLVERSION,
                     eopts.curlopt_sslversion);
  }
  if (eopts.curlopt_capath != NULL) {
    curl_easy_setopt(conn->easy, CURLOPT_CAPATH,
                     eopts.curlopt_capath);
  }
  if (eopts.curlopt_cacert != NULL) {
    curl_easy_setopt(conn->easy, CURLOPT_CAINFO,
                     eopts.curlopt_cacert);
  }
  #if LIBCURL_VERSION_NUM >= 0x075700 /* Available since 7.87.0 */
  /* CA cache only works when CAPATH is not set (single file, not
   * directory). 0 is passed on too: it is how curl is told not to cache. */
  if (eopts.curlopt_capath == NULL) {
    curl_easy_setopt(conn->easy, CURLOPT_CA_CACHE_TIMEOUT, eopts.curlopt_ca_cache_timeout);
  }
  #endif
  curl_easy_setopt(conn->easy, CURLOPT_TIMEOUT_MS, eopts.curlopt_timeout_ms);
  curl_easy_setopt(conn->easy, CURLOPT_DNS_CACHE_TIMEOUT, eopts.curlopt_dns_cache_timeout);
  curl_easy_setopt(conn->easy, CURLOPT_MAXREDIRS, eopts.curlopt_maxredirs);
  curl_easy_setopt(conn->easy, CURLOPT_LOW_SPEED_LIMIT, eopts.curlopt_low_speed_limit);
  curl_easy_setopt(conn->easy, CURLOPT_LOW_SPEED_TIME, eopts.curlopt_low_speed_time);
  if (eopts.curlopt_http_auth != -1) {
    curl_easy_setopt(conn->easy, CURLOPT_HTTPAUTH,
                     eopts.curlopt_http_auth);
  }
  if (eopts.curlopt_username != NULL) {
    curl_easy_setopt(conn->easy, CURLOPT_USERNAME,
                     eopts.curlopt_username);
  }
  if (eopts.curlopt_password != NULL) {
    curl_easy_setopt(conn->easy, CURLOPT_PASSWORD,
                     eopts.curlopt_password);
  }
  if (eopts.curlopt_proxy != NULL) {
    curl_easy_setopt(conn->easy, CURLOPT_PROXY,
                     eopts.curlopt_proxy);
  }
  if (eopts.curlopt_interface != NULL) {
    curl_easy_setopt(conn->easy, CURLOPT_INTERFACE,
                     eopts.curlopt_interface);
  }
  #if LIBCURL_VERSION_NUM >= 0x072800 /* Available since 7.40.0 */
  if (global->ver->features & CURL_VERSION_UNIX_SOCKETS) {
    if (eopts.curlopt_unix_socket_path != NULL) {
      curl_easy_setopt(conn->easy, CURLOPT_UNIX_SOCKET_PATH,
                       eopts.curlopt_unix_socket_path);
    }
  }
  #endif
  #if LIBCURL_VERSION_NUM >= 0x073100 /* Available since 7.49.0 */
  curl_easy_setopt(conn->easy, CURLOPT_TCP_FASTOPEN, eopts.curlopt_tcp_fastopen);
  #endif
  curl_easy_setopt(conn->easy, CURLOPT_COOKIEFILE, "");
  nc = req_cookies;
  while (nc) {
    curl_easy_setopt(conn->easy, CURLOPT_COOKIELIST, nc->data);
    nc = nc->next;
  }
  #if LIBCURL_VERSION_NUM >= 0x073E00 /* Available since 7.62.0 */
  curl_easy_setopt(conn->easy, CURLOPT_DOH_URL, eopts.curlopt_doh_url);
  #endif
  /* Always attach share object for DNS caching; SSL session sharing is also enabled */
  curl_easy_setopt(conn->easy, CURLOPT_SHARE, global->shobject);
  if (eopts.curlopt_sslcert != NULL) {
    curl_easy_setopt(conn->easy, CURLOPT_SSLCERT,
                     eopts.curlopt_sslcert);
  }
  if (eopts.curlopt_sslkey != NULL) {
    curl_easy_setopt(conn->easy, CURLOPT_SSLKEY,
                     eopts.curlopt_sslkey);
  }
  #if LIBCURL_VERSION_NUM >= 0x074700 /* Available since 7.71.0 */
  if (eopts.curlopt_sslkey_blob != NULL) {
    struct curl_blob blob;
    blob.data = eopts.curlopt_sslkey_blob;
    blob.len = eopts.curlopt_sslkey_blob_size;
    blob.flags = CURL_BLOB_COPY;
    curl_easy_setopt(conn->easy, CURLOPT_SSLKEY_BLOB, &blob);
    curl_easy_setopt(conn->easy, CURLOPT_SSLKEYTYPE, "DER");
  }
  #endif
  #if LIBCURL_VERSION_NUM < 0x070902 /* Renamed in 7.9.2 */
  #define CURLOPT_KEYPASSWD CURLOPT_SSLCERTPASSWD
  #elif LIBCURL_VERSION_NUM < 0x071004 /* and again in 7.16.4 */
  #define CURLOPT_KEYPASSWD CURLOPT_SSLKEYPASSWD
  #endif
  if (eopts.curlopt_keypasswd != NULL) {
    curl_easy_setopt(conn->easy, CURLOPT_KEYPASSWD,
                     eopts.curlopt_keypasswd);
  } else if (eopts.curlopt_sslkey != NULL || eopts.curlopt_sslkey_blob != NULL) {
    /* This is to suppress an "Enter PEM pass phrase" prompt if the key requires
       a passphrase and none was provided */
    curl_easy_setopt(conn->easy, CURLOPT_KEYPASSWD, "");
  }

  if (eopts.curlopt_userpwd != NULL) {
    curl_easy_setopt(conn->easy, CURLOPT_USERPWD,
                     eopts.curlopt_userpwd);
  }

  free_eopts(&eopts);

  set_method(method, conn);
  rc = curl_multi_add_handle(global->multi, conn->easy);
  mcode_or_die("new_conn: curl_multi_add_handle", rc);
}

static void send_parse_error_to_erlang(GlobalInfo *global,
                                       erlang_pid *pid, erlang_ref *ref,
                                       const char *msg) {
  ei_x_buff result;
  size_t msg_len = strlen(msg);

  begin_msg(&result, "error", pid, ref);
  if (ei_x_encode_tuple_header(&result, 3) ||
      ei_x_encode_atom(&result, "bad_opts") ||
      ei_x_encode_binary(&result, msg, msg_len) ||
      ei_x_encode_empty_list(&result)) {
    errx(2, "Failed to encode parse error");
  }

  send_to_erlang(global, result.buff, result.index);
  ei_x_free(&result);
}

/* Whether a string decoded from Erlang holds a NUL, at which curl, given
 * it as a C string, would end it. katipo_req rejects such a string as
 * bad_opts; this is the port's own check. */
static int has_nul(const char *str, int size) {
  return memchr(str, '\0', (size_t)size) != NULL;
}

static int parse_slist(char *buf, int *index, struct curl_slist **out) {
  int num_items;
  int erl_type;
  int size;
  long sizel;

  if (ei_decode_list_header(buf, index, &num_items)) {
    return -1;
  }
  *out = NULL;
  for (int i = 0; i < num_items; i++) {
    if (ei_get_type(buf, index, &erl_type, &size)) {
      return -1;
    }
    char *item = (char *)xmalloc((size_t)size + 1);
    if (ei_decode_binary(buf, index, item, &sizel) || has_nul(item, size)) {
      free(item);
      return -1;
    }
    item[size] = '\0';
    *out = xslist_append(*out, item);
    free(item);
  }
  if (num_items > 0 && ei_skip_term(buf, index)) {
    return -1;
  }
  return 0;
}

/* The body: iodata, flattened into body->data; {file, Path}, whose path
 * goes to body->path; or {stream, Length}, Length -1 when not declared. */
static int parse_body(char *buf, int *index, ReqBody *body) {
  int erl_type;
  int size;
  int index_prev;

  if (ei_get_type(buf, index, &erl_type, &size)) {
    return -1;
  }
  if (erl_type == ERL_SMALL_TUPLE_EXT) {
    char tag[MAXATOMLEN];
    int arity;
    long len;
    long long length;

    if (ei_decode_tuple_header(buf, index, &arity) || arity != 2 ||
        ei_decode_atom(buf, index, tag)) {
      return -1;
    }
    if (strcmp(tag, "stream") == 0) {
      if (ei_decode_longlong(buf, index, &length) || length < -1) {
        return -1;
      }
      body->stream = 1;
      body->length = (curl_off_t)length;
      return 0;
    }
    if (strcmp(tag, "file") != 0 ||
        ei_get_type(buf, index, &erl_type, &size) ||
        erl_type != ERL_BINARY_EXT) {
      return -1;
    }
    body->path = (char *)xmalloc((size_t)size + 1);
    if (ei_decode_binary(buf, index, body->path, &len) ||
        has_nul(body->path, size)) {
      free(body->path);
      body->path = NULL;
      return -1;
    }
    body->path[size] = '\0';
    return 0;
  }
  index_prev = *index;
  if (ei_decode_iodata(buf, index, &body->size, NULL)) {
    return -1;
  }
  *index = index_prev;
  body->data = (char *)xmalloc((size_t)body->size);
  if (ei_decode_iodata(buf, index, &body->size, body->data)) {
    free(body->data);
    body->data = NULL;
    return -1;
  }
  return 0;
}

static int parse_eopts(char *buf, int *index, EasyOpts *eopts) {
  int num_eopts;
  int arity;
  int erl_type;
  int size;
  long eopt;
  long eopt_long;
  long sizel;
  char *eopt_binary;

  if (ei_decode_list_header(buf, index, &num_eopts)) {
    return -1;
  }
  for (int i = 0; i < num_eopts; i++) {
    if (ei_decode_tuple_header(buf, index, &arity) ||
        ei_decode_long(buf, index, &eopt)) {
      return -1;
    }

    if (ei_get_type(buf, index, &erl_type, &size)) {
      return -1;
    }
    switch (erl_type) {
    case ERL_SMALL_INTEGER_EXT:
    case ERL_INTEGER_EXT:
      if (ei_decode_long(buf, index, &eopt_long)) {
        return -1;
      }
      switch (eopt) {
      case K_CURLOPT_CONNECTTIMEOUT_MS:
        eopts->curlopt_connecttimeout_ms = eopt_long;
        break;
      case K_CURLOPT_FOLLOWLOCATION:
        eopts->curlopt_followlocation = eopt_long;
        break;
      case K_CURLOPT_SSL_VERIFYHOST:
        eopts->curlopt_ssl_verifyhost = eopt_long;
        break;
      case K_CURLOPT_SSL_VERIFYPEER:
        eopts->curlopt_ssl_verifypeer = eopt_long;
        break;
      case K_CURLOPT_TIMEOUT_MS:
        eopts->curlopt_timeout_ms = eopt_long;
        break;
      case K_CURLOPT_MAXREDIRS:
        eopts->curlopt_maxredirs = eopt_long;
        break;
      case K_CURLOPT_TCP_FASTOPEN:
        eopts->curlopt_tcp_fastopen = eopt_long;
        break;
      case K_CURLOPT_HTTP_AUTH:
        if (eopt_long == K_CURLAUTH_BASIC) {
          eopts->curlopt_http_auth = CURLAUTH_BASIC;
        } else if (eopt_long == K_CURLAUTH_DIGEST) {
          eopts->curlopt_http_auth = CURLAUTH_DIGEST;
        } else if (eopt_long == K_CURLAUTH_NTLM) {
          eopts->curlopt_http_auth = CURLAUTH_NTLM;
        } else if (eopt_long == K_CURLAUTH_NEGOTIATE) {
          eopts->curlopt_http_auth = CURLAUTH_NEGOTIATE;
        } else if (eopt_long != K_CURLAUTH_UNDEFINED) {
          return -1;
        }
        break;
      case K_CURLOPT_HTTP_VERSION:
        eopts->curlopt_http_version = eopt_long;
        break;
      case K_CURLOPT_VERBOSE:
        eopts->curlopt_verbose = eopt_long;
        break;
      case K_CURLOPT_SSLVERSION:
        eopts->curlopt_sslversion = eopt_long;
        break;
      case K_CURLOPT_DNS_CACHE_TIMEOUT:
        eopts->curlopt_dns_cache_timeout = eopt_long;
        break;
      case K_CURLOPT_CA_CACHE_TIMEOUT:
        eopts->curlopt_ca_cache_timeout = eopt_long;
        break;
      case K_CURLOPT_PIPEWAIT:
        eopts->curlopt_pipewait = eopt_long;
        break;
      case K_CURLOPT_STREAM:
        eopts->curlopt_stream = eopt_long;
        break;
      case K_CURLOPT_STREAM_WINDOW:
        eopts->curlopt_stream_window = eopt_long;
        break;
      case K_CURLOPT_LOW_SPEED_LIMIT:
        eopts->curlopt_low_speed_limit = eopt_long;
        break;
      case K_CURLOPT_LOW_SPEED_TIME:
        eopts->curlopt_low_speed_time = eopt_long;
        break;
      case K_CURLOPT_MAX_BODY_SIZE:
        eopts->curlopt_max_body_size = eopt_long;
        break;
      case K_CURLOPT_DECODE:
        eopts->curlopt_decode = eopt_long;
        break;
      default:
        break;
      }
      break;
    case ERL_BINARY_EXT:
      eopt_binary = (char *)xmalloc((size_t)size + 1);
      if (ei_decode_binary(buf, index, eopt_binary, &sizel) ||
          (eopt != K_CURLOPT_SSLKEY_BLOB && has_nul(eopt_binary, size))) {
        free(eopt_binary);
        return -1;
      }
      eopt_binary[size] = '\0';
      switch (eopt) {
      case K_CURLOPT_CAPATH:
        eopts->curlopt_capath = eopt_binary;
        break;
      case K_CURLOPT_CACERT:
        eopts->curlopt_cacert = eopt_binary;
        break;
      case K_CURLOPT_USERNAME:
        eopts->curlopt_username = eopt_binary;
        break;
      case K_CURLOPT_PASSWORD:
        eopts->curlopt_password = eopt_binary;
        break;
      case K_CURLOPT_PROXY:
        eopts->curlopt_proxy = eopt_binary;
        break;
      case K_CURLOPT_INTERFACE:
        eopts->curlopt_interface = eopt_binary;
        break;
      case K_CURLOPT_UNIX_SOCKET_PATH:
        eopts->curlopt_unix_socket_path = eopt_binary;
        break;
      case K_CURLOPT_DOH_URL:
        eopts->curlopt_doh_url = eopt_binary;
        break;
      case K_CURLOPT_SSLCERT:
        eopts->curlopt_sslcert = eopt_binary;
        break;
      case K_CURLOPT_SSLKEY:
        eopts->curlopt_sslkey = eopt_binary;
        break;
      case K_CURLOPT_SSLKEY_BLOB:
        eopts->curlopt_sslkey_blob = eopt_binary;
        eopts->curlopt_sslkey_blob_size = size;
        break;
      case K_CURLOPT_KEYPASSWD:
        eopts->curlopt_keypasswd = eopt_binary;
        break;
      case K_CURLOPT_USERPWD:
        eopts->curlopt_userpwd = eopt_binary;
        break;
      default:
        free(eopt_binary);
      }
      break;
    case ERL_ATOM_EXT:
      if (ei_skip_term(buf, index)) {
        return -1;
      }
      break;
    default:
      return -1;
    }
  }

  if (num_eopts > 0 && ei_skip_term(buf, index)) {
    return -1;
  }
  return 0;
}

static void free_eopts(EasyOpts *eopts) {
  free(eopts->curlopt_capath);
  free(eopts->curlopt_cacert);
  free(eopts->curlopt_username);
  free(eopts->curlopt_password);
  free(eopts->curlopt_proxy);
  free(eopts->curlopt_interface);
  free(eopts->curlopt_unix_socket_path);
  free(eopts->curlopt_doh_url);
  free(eopts->curlopt_sslcert);
  free(eopts->curlopt_sslkey);
  free(eopts->curlopt_sslkey_blob);
  free(eopts->curlopt_keypasswd);
  free(eopts->curlopt_userpwd);
}

/* Decode and act on one complete frame from Erlang: a request, or a
 * cancel or flow command. buf holds the term, version byte first; it is
 * the caller's, and good only for the call. Split out of erl_input so the
 * decoding can be fuzzed without the pipe (see fuzz/). The frame is len
 * bytes. */
static void handle_frame(GlobalInfo *global, char *buf, size_t len) {
  int index;
  int version;
  int arity;
  int erl_type;
  int size;
  long sizel;
  long method;

  /* Per-request state — initialized here so goto cleanup can free safely */
  erlang_pid *pid = NULL;
  erlang_ref *ref = NULL;
  int have_identity = 0;
  char *url = NULL;
  struct curl_slist *req_headers = NULL;
  struct curl_slist *req_cookies = NULL;
  ReqBody body = {0};
  EasyOpts eopts = {0};

  index = 0;
  pid = xmalloc(sizeof(*pid));
  ref = xmalloc(sizeof(*ref));

  if (ei_decode_version(buf, &index, &version) ||
      ei_decode_tuple_header(buf, &index, &arity) ||
      ei_decode_pid(buf, &index, pid) ||
      ei_decode_ref(buf, &index, ref)) {
    goto cleanup;
  }

  /* Cancel command: {Pid, Ref, cancel} (arity 3). Abort the matching
   * in-flight transfer if we still have it; no response is sent.
   * Commands are discriminated by arity plus their tag atom (requests
   * are 8-tuples); malformed commands are dropped silently -- replying
   * would be delivered as a terminal message for a healthy request. */
  if (arity == 3) {
    char cancel_atom[MAXATOMLEN];
    if (ei_decode_atom(buf, &index, cancel_atom) ||
        strcmp(cancel_atom, "cancel") != 0) {
      fprintf(stderr, "ERROR: Couldn't decode cancel command\n");
    } else {
      cancel_conn(global, pid, ref);
    }
    free(pid);
    free(ref);
    return;
  }

  /* Flow command: {Pid, Ref, flow, N} (arity 4). Grant N more chunk
   * credits to the matching streaming transfer.
   * Body command: {Pid, Ref, body, Data | eof} (arity 4). The next chunk of
   * a streamed request body, or its end. */

  if (arity == 4) {
    char tag[MAXATOMLEN];
    long flow_n;
    if (ei_decode_atom(buf, &index, tag)) {
      fprintf(stderr, "ERROR: Couldn't decode command\n");
    } else if (strcmp(tag, "flow") == 0) {
      if (ei_decode_long(buf, &index, &flow_n)) {
        fprintf(stderr, "ERROR: Couldn't decode flow command\n");
      } else {
        flow_conn(global, pid, ref, flow_n);
      }
    } else if (strcmp(tag, "body") == 0) {
      /* The chunk is the frame's raw bytes after the term, whose own
       * element is an empty-binary placeholder: the mirror of a body frame
       * (begin_body_frame), so the chunk is neither copied into the term
       * nor decoded. Anything else fails the upload rather than leave the
       * caller waiting for a demand. */
      char eof_atom[MAXATOMLEN];
      int at = index;
      if (ei_decode_atom(buf, &at, eof_atom) == 0 && strcmp(eof_atom, "eof") == 0) {
        body_conn(global, pid, ref, BODY_EOF, NULL, 0);
      } else if (ei_get_type(buf, &index, &erl_type, &size) == 0 &&
                 erl_type == ERL_BINARY_EXT && size == 0 &&
                 ei_skip_term(buf, &index) == 0 && (size_t)index <= len) {
        body_conn(global, pid, ref, BODY_CHUNK, buf + index, len - (size_t)index);
      } else {
        body_conn(global, pid, ref, BODY_BAD, NULL, 0);
      }
    } else {
      fprintf(stderr, "ERROR: Unknown command %s\n", tag);
    }
    free(pid);
    free(ref);
    return;
  }

  if (ei_decode_long(buf, &index, &method) ||
      ei_get_type(buf, &index, &erl_type, &size)) {
    goto cleanup;
  }
  /* Only now do we consider the identity usable for a parse-error reply:
   * a request with an undecodable method is dropped silently (have_identity
   * stays 0), matching the behaviour before cancellation was added. */
  have_identity = 1;

  url = (char *)xmalloc((size_t)size + 1);
  if (ei_decode_binary(buf, &index, url, &sizel) || has_nul(url, size)) {
    goto cleanup;
  }
  url[size] = '\0';

  if (parse_slist(buf, &index, &req_headers) != 0) {
    goto cleanup;
  }

  if (parse_slist(buf, &index, &req_cookies) != 0) {
    goto cleanup;
  }

  if (parse_body(buf, &index, &body) != 0) {
    goto cleanup;
  }

  /* Erlang leaves out an option at its default here, so keep
   * ?PORT_DEFAULTS (src/katipo_internal.hrl) in step. */
  eopts = (EasyOpts){
      .curlopt_connecttimeout_ms = 30000,
      .curlopt_ssl_verifyhost = 2,
      .curlopt_ssl_verifypeer = 1,
      .curlopt_timeout_ms = 30000,
      .curlopt_maxredirs = 9,
      .curlopt_http_auth = -1,
      .curlopt_dns_cache_timeout = 60,
      .curlopt_ca_cache_timeout = 86400,
      .curlopt_pipewait = 1,
      .curlopt_stream_window = -1,
      .curlopt_max_body_size = -1,
      .curlopt_decode = 1,
  };

  if (parse_eopts(buf, &index, &eopts) != 0) {
    goto cleanup;
  }

  new_conn(method, url, req_headers, req_cookies, &body, eopts, pid, ref,
           global);

  return;

cleanup:
  if (have_identity) {
    send_parse_error_to_erlang(global, pid, ref, "Couldn't read req");
  } else {
    fprintf(stderr, "ERROR: Couldn't decode request identity (pid/ref)\n");
  }
  free(pid);
  free(ref);
  free(url);
  free(body.data);
  free(body.path);
  curl_slist_free_all(req_headers);
  curl_slist_free_all(req_cookies);
  free_eopts(&eopts);
}

/* Act on one frame. Valid ETF always starts with version tag 131. A
 * mismatch means the pipe framing is corrupt and unrecoverable (we can no
 * longer trust subsequent length prefixes), so exit and let the supervisor
 * restart the port with a fresh pipe. Well-framed terms that merely decode
 * to the wrong shape are handled gracefully via the `goto cleanup` path in
 * handle_frame, which replies with an error and continues. */
static void dispatch_frame(GlobalInfo *global, char *buf, size_t len) {
  if (len < 1 || (unsigned char)buf[0] != 131) {
    errx(2, "Invalid packet: not an Erlang term (first byte: %u)",
         len < 1 ? 0u : (unsigned)(unsigned char)buf[0]);
  }
  handle_frame(global, buf, len);
}

/* Act on every whole frame at the front of rbuf, in place, and keep what
 * follows for the next read. A frame that could not fit in rbuf moves,
 * as much of it as has arrived, to a buffer of its own. Either way rbuf
 * is left with room to read into. */
static void take_frames(GlobalInfo *global) {
  size_t pos = 0;

  while (global->rlen - pos >= 4) {
    uint32_t len;
    size_t have = global->rlen - pos - 4;

    memcpy(&len, global->rbuf + pos, sizeof(len));
    len = ntohl(len);
    if (have >= len) {
      dispatch_frame(global, global->rbuf + pos + 4, len);
      pos += 4 + (size_t)len;
    } else if ((size_t)len + 4 > KATIPO_RBUF_SIZE) {
      global->fbuf = xmalloc(len);
      memcpy(global->fbuf, global->rbuf + pos + 4, have);
      global->flen = len;
      global->fhave = have;
      pos = global->rlen;
    } else {
      break;
    }
  }
  if (pos > 0) {
    memmove(global->rbuf, global->rbuf + pos, global->rlen - pos);
    global->rlen -= pos;
  }
}

/* Erlang's frames, read from fd (the port's stdin) as it becomes
 * readable. Not through a bufferevent: libevent 2.1 reads 4 KB at a time
 * into one, and each frame was then copied out of it, so a 1 MB request
 * body took 256 reads, each its own turn of the event loop. */
static void erl_input(evutil_socket_t fd, short what, void *arg) {
  GlobalInfo *global = (GlobalInfo *)arg;
  (void)what;

  /* A bounded number of reads, and at most a buffer's worth of frames
   * acted on, so that curl's sockets and timer get a turn; the event fires
   * again while there is more to read. */
  size_t taken = 0;

  for (int reads = 0; reads < 16 && taken < KATIPO_RBUF_SIZE; reads++) {
    char *into;
    size_t room;
    ssize_t n;

    /* room is never 0, which read would report as end of file: fbuf is
     * dropped once full, and take_frames leaves rbuf with room. */
    if (global->fbuf != NULL) {
      into = global->fbuf + global->fhave;
      room = global->flen - global->fhave;
    } else {
      into = global->rbuf + global->rlen;
      room = KATIPO_RBUF_SIZE - global->rlen;
    }
    /* A frame can be up to 4 GB, but macOS fails a read of more than
     * INT_MAX bytes outright. */
    if (room > INT_MAX) {
      room = INT_MAX;
    }
    n = read(fd, into, room);
    if (n == 0) {
      exit(-1); /* Erlang closed the port */
    }
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return;
      }
      exit(-1);
    }

    if (global->fbuf == NULL) {
      global->rlen += (size_t)n;
      taken += (size_t)n;
      take_frames(global);
    } else {
      global->fhave += (size_t)n;
      if (global->fhave == global->flen) {
        char *buf = global->fbuf;

        global->fbuf = NULL;
        dispatch_frame(global, buf, global->flen);
        free(buf);
      }
    }
    /* A short read emptied the pipe: wait for the event to fire again
     * rather than read once more only to be told EAGAIN. */
    if ((size_t)n < room) {
      return;
    }
  }
}

/* Read Erlang's frames from fd. Split out of erlang_init for the fuzz
 * target, which reads them from a pipe of its own. */
static void erl_input_init(GlobalInfo *global, evutil_socket_t fd) {
  global->rbuf = xmalloc(KATIPO_RBUF_SIZE);
  if (evutil_make_socket_nonblocking(fd) < 0) {
    errx(2, "Could not make the input non-blocking");
  }
  global->from_erlang = event_new(global->evbase, fd, EV_READ | EV_PERSIST,
                                  erl_input, global);
  if (global->from_erlang == NULL || event_add(global->from_erlang, NULL)) {
    errx(2, "Could not watch the input");
  }
}

static void erl_error(struct bufferevent *ev, short event, void *ud) {
  (void)ev;
  (void)event;
  (void)ud;
  exit(-1);
}

static void erlang_init(GlobalInfo *global) {
  erl_input_init(global, STDIN_FILENO);

  global->to_erlang = bufferevent_socket_new(global->evbase, STDOUT_FILENO, 0);
  if (global->to_erlang == NULL) {
    errx(2, "bufferevent_socket_new");
  }
  bufferevent_setcb(global->to_erlang, NULL, NULL, erl_error, global);
  /* erts hands the port a blocking pipe, in which a write as large as
   * size_writes allows would hold up the event loop until Erlang had read
   * nearly all of it. */
  if (evutil_make_socket_nonblocking(STDOUT_FILENO) < 0) {
    errx(2, "Could not make the output non-blocking");
  }

  bufferevent_enable(global->to_erlang, EV_WRITE);
}

/* Everything the port sets up before reading from Erlang: ei, the event
 * base, the curl multi and share handles and the multi's callbacks. Split
 * out of main so the fuzz targets start from the same state. */
static void global_init(GlobalInfo *global) {
  memset(global, 0, sizeof(*global));

  if (ei_init() != 0) {
    errx(2, "ei_init failed");
  }

  global->evbase = event_base_new();
  if (!global->evbase) {
    errx(2, "event_base_new failed");
  }

  if (curl_global_init(CURL_GLOBAL_ALL)) {
    errx(2, "curl_global_init failed");
  }
  global->multi = curl_multi_init();
  if (!global->multi) {
    errx(2, "curl_multi_init failed");
  }
  global->shobject = curl_share_init();
  if (!global->shobject) {
    errx(2, "curl_share_init failed");
  }
  if (CURLSHE_OK != curl_share_setopt(global->shobject, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION)) {
    errx(2, "curl_share_setopt SSL_SESSION failed");
  }
  if (CURLSHE_OK != curl_share_setopt(global->shobject, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS)) {
    errx(2, "curl_share_setopt DNS failed");
  }
  global->timer_event = evtimer_new(global->evbase, timer_cb, global);
  global->ver = curl_version_info(CURLVERSION_NOW);
  resize_buckets(global, 256);

  curl_multi_setopt(global->multi, CURLMOPT_SOCKETFUNCTION, sock_cb);
  curl_multi_setopt(global->multi, CURLMOPT_SOCKETDATA, global);
  curl_multi_setopt(global->multi, CURLMOPT_TIMERFUNCTION, multi_timer_cb);
  curl_multi_setopt(global->multi, CURLMOPT_TIMERDATA, global);
}

int main(int argc, char **argv) {
  GlobalInfo global;
  int option_index = 0;
  int c;
  long pipelining = 0;
  long max_total_connections = 0;
  long maxconnects = -1; /* unset */
  long default_maxconnects = DEFAULT_MAXCONNECTS;

  struct option long_options[] = {
    { "pipelining", required_argument, 0, 'p' },
    { "max-total-connections", required_argument, 0, 'c' },
    { "max-concurrent-streams", required_argument, 0, 's' },
    { "maxconnects", required_argument, 0, 'm' },
    { "max-host-connections", required_argument, 0, 'h' },
    { 0, 0, 0, 0 }
  };

  /* A write to a connection the peer has closed must fail with EPIPE, not
   * kill the port: curl leaves SIGPIPE to the application under
   * CURLOPT_NOSIGNAL. */
  signal(SIGPIPE, SIG_IGN);

  /* Cap RLIMIT_NOFILE to prevent ei_init() failure.
   * ei_init() calls sysconf(_SC_OPEN_MAX) and allocates a tracking structure
   * sized for that many fds. When ulimit is unlimited, sysconf returns
   * LONG_MAX causing malloc to fail with ENOMEM. */
  {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
      if (rl.rlim_cur > 1048576) {
        rl.rlim_cur = 1048576;
        setrlimit(RLIMIT_NOFILE, &rl);
      }
      /* Idle connections kept are open files: leave half for the rest. */
      if (rl.rlim_cur / 2 < (rlim_t)default_maxconnects) {
        default_maxconnects = (long)(rl.rlim_cur / 2);
      }
    }
  }

  global_init(&global);

  while (1) {
    c = getopt_long(argc, argv, "p:c:s:m:h:", long_options, &option_index);
    if (c == -1)
      break;
    switch (c) {
      case 'p':
        pipelining = strtol(optarg, NULL, 10);
        if (pipelining < 0 || pipelining > 2) {
          errx(2, "Bad pipelining arg '%ld'\n", pipelining);
        }
        curl_multi_setopt(global.multi, CURLMOPT_PIPELINING, pipelining);
        break;
      case 'c':
        max_total_connections = strtol(optarg, NULL, 10);
        curl_multi_setopt(global.multi, CURLMOPT_MAX_TOTAL_CONNECTIONS,
                          max_total_connections);
        break;
#if LIBCURL_VERSION_NUM >= 0x074300 /* 7.67.0 */
      case 's':
        curl_multi_setopt(global.multi, CURLMOPT_MAX_CONCURRENT_STREAMS,
                          strtol(optarg, NULL, 10));
        break;
#endif
      case 'm':
        /* Size it above peak concurrent connections: an undersized cache
         * defeats reuse, and the churn leaves half-closed sockets faster
         * than curl reaps them. 0 is curl's own default (see below). */
        maxconnects = strtol(optarg, NULL, 10);
        break;
      case 'h':
        curl_multi_setopt(global.multi, CURLMOPT_MAX_HOST_CONNECTIONS,
                          strtol(optarg, NULL, 10));
        break;
      default:
        errx(2, "Unknown option '%c'\n", c);
    }
  }

  /* Left unset, curl (7.88 and 8.5 at least; 8.23 does not) caps its
   * connection cache at four times the transfers in the multi handle at
   * that moment. Each request is a transfer that comes and goes, so every
   * dip in concurrency closes idle connections the next requests then
   * reopen: a sixth of all requests at 16 concurrent, over TLS each with a
   * new handshake. Keep as many as may be open at once instead. */
  if (maxconnects < 0) {
    maxconnects = max_total_connections > 0 ? max_total_connections
                                            : default_maxconnects;
  }
  curl_multi_setopt(global.multi, CURLMOPT_MAXCONNECTS, maxconnects);

  erlang_init(&global);

  event_base_dispatch(global.evbase);

  /* Cleanup */
  event_free(global.from_erlang);
  free(global.rbuf);
  free(global.fbuf);
  free(global.buckets);
  bufferevent_free(global.to_erlang);
  curl_multi_cleanup(global.multi);
  curl_share_cleanup(global.shobject);
  curl_global_cleanup();
  event_free(global.timer_event);
  event_base_free(global.evbase);

  return (0);
}
