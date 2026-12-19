/* Private host-side checks using the same libsepol as Android secilc.
 * Only counts and zero-based input indices are emitted. Never load a
 * policy into the running kernel or print the supplied security labels.
 */
#include <stdio.h>
#include <string.h>
#include <sepol/policydb/policydb.h>
#include <sepol/context.h>

int main(int argc, char **argv) {
    FILE *in;
    sepol_policy_file_t *pf = NULL;
    sepol_policydb_t *db = NULL;
    if (argc != 2 || !(in = fopen(argv[1], "rb")) ||
        sepol_policy_file_create(&pf) || sepol_policydb_create(&db)) return 2;
    sepol_policy_file_set_fp(pf, in);
    if (sepol_policydb_read(db, pf)) return 2;
    fclose(in);
    sepol_policy_file_free(pf);

    unsigned permissive = ebitmap_cardinality(&db->p.permissive_map);
    unsigned total = 0, invalid = 0;
    char line[4096];
    printf("{\"permissive\":%u,\"invalid_rows\":[", permissive);
    while (fgets(line, sizeof line, stdin)) {
        if (!strchr(line, '\n')) return 2;
        line[strcspn(line, "\r\n")] = 0;
        sepol_context_t *ctx = NULL;
        if (sepol_context_from_string(NULL, line, &ctx) || !ctx ||
            sepol_context_check(NULL, db, ctx)) {
            printf("%s%u", invalid ? "," : "", total);
            invalid++;
        }
        if (ctx) sepol_context_free(ctx);
        total++;
    }
    if (ferror(stdin)) return 2;
    sepol_policydb_free(db);
    printf("],\"contexts\":%u,\"invalid\":%u}\n", total, invalid);
    return permissive || !total || invalid;
}
