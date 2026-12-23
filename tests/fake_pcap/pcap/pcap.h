/* As much of libpcap as capture.c uses, for tests/test_capture.c. */
#ifndef FAKE_PCAP_H
#define FAKE_PCAP_H

#include <sys/time.h>
#include <sys/types.h>

#define PCAP_ERRBUF_SIZE 256
#define PCAP_ERROR (-1)
#define PCAP_ERROR_BREAK (-2)

typedef struct pcap pcap_t;
struct pcap_pkthdr {
    struct timeval ts;
    unsigned int caplen;
    unsigned int len;
};
struct pcap_stat {
    unsigned int ps_recv;
    unsigned int ps_drop;
    unsigned int ps_ifdrop;
};

pcap_t *pcap_create(const char *name, char *err);
int pcap_set_snaplen(pcap_t *p, int n);
int pcap_set_promisc(pcap_t *p, int on);
int pcap_set_timeout(pcap_t *p, int ms);
int pcap_set_buffer_size(pcap_t *p, int n);
int pcap_activate(pcap_t *p);
const char *pcap_geterr(pcap_t *p);
const char *pcap_statustostr(int rc);
int pcap_datalink(pcap_t *p);
const char *pcap_datalink_val_to_name(int link);
int pcap_setnonblock(pcap_t *p, int on, char *err);
int pcap_fileno(pcap_t *p);
int pcap_next_ex(pcap_t *p, struct pcap_pkthdr **hdr, const u_char **frame);
int pcap_stats(pcap_t *p, struct pcap_stat *ps);
void pcap_breakloop(pcap_t *p);
void pcap_close(pcap_t *p);

#endif
