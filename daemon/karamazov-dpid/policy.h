#ifndef KARAMAZOV_DPID_POLICY_H
#define KARAMAZOV_DPID_POLICY_H

#include "dpi_engine.h"

#include <stddef.h>
#include <stdint.h>

#define KARAMAZOV_MAX_POLICY_RULES 256u

typedef enum policy_action {
    KARAMAZOV_ACT_ALLOW = 0,
    KARAMAZOV_ACT_ALERT = 1,
    KARAMAZOV_ACT_DROP_RST = 2,
    KARAMAZOV_ACT_BAN = 3
} policy_action_t;

typedef struct policy_rule {
    int rule_id;
    policy_action_t action;
    uint16_t vlan_id;   /* 0 = any VLAN */
    uint16_t min_risk;  /* 0 = ignore risk score */
    char app[48];       /* "" or "*" = any */
    char category[32];  /* "" or "*" = any */
    char sni_pattern[256]; /* "" or "*" = any; supports '*' / '?' globs */
    char ja4[64];       /* "" or "*" = any */
} policy_rule_t;

typedef struct policy_set {
    policy_rule_t rules[KARAMAZOV_MAX_POLICY_RULES];
    size_t count;
} policy_set_t;

/* Initialize an empty policy set. */
void policy_init(policy_set_t *ps);

/* Append a rule to the bounded policy set. Returns 0 on success, -1 if full or invalid. */
int policy_add_rule(policy_set_t *ps, const policy_rule_t *rule);

/*
 * Parse line-based policy config:
 *   action|vlan|app|category|sni_pattern|ja4|min_risk
 * Skips '#' comments and blank lines.
 * Returns 0 on success, -1 on file open error or malformed rule.
 */
int policy_load(policy_set_t *ps, const char *path);

/*
 * Evaluate rules in order against *res.
 * Sets *matched_rule_id (when non-NULL) to the matched rule's rule_id, or -1 if none matched.
 * Defaults to KARAMAZOV_ACT_ALLOW if no rule matches.
 */
policy_action_t policy_match(const policy_set_t *ps,
                             const dpi_result_t *res,
                             int *matched_rule_id);

/* Return lowercase string representation of a policy_action_t. */
const char *policy_action_name(policy_action_t act);

#endif /* KARAMAZOV_DPID_POLICY_H */
