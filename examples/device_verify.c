/* Minimal hardware-provider consumer. No software passwords or raw private keys.
 * This is a lab sample; expected product/subject and issuer key must be
 * configured by the real application's trusted policy, not by the license.
 */
#include "kryptolith.h"
#include <stdio.h>
#include <string.h>
static kryptolith_slice text(const char *s) {
    kryptolith_slice result = {(const uint8_t *)s, strlen(s)};
    return result;
}
int main(int argc, char **argv) {
    if (argc != 7 || (strcmp(argv[5],"windows-tpm") && strcmp(argv[5],"linux-tpm"))) {
        fprintf(stderr,"Usage: device_verify <license> <trusted.kpub> <product> <subject> <windows-tpm|linux-tpm> <locator>\n");
        return 2;
    }
    if (kryptolith_device_abi_version()!=KRYPTOLITH_DEVICE_ABI_VERSION) return 1;
    kryptolith_device_request req={0};
    kryptolith_device_result result={0};
    uint8_t error[1024]={0};
    req.abi_version=KRYPTOLITH_DEVICE_ABI_VERSION;req.operation=K_DEVICE_VERIFY_OFFLINE;
    req.document=text(argv[1]);req.key=text(argv[2]);req.product=text(argv[3]);req.subject=text(argv[4]);
    req.provider=text(argv[5]);req.locator=text(argv[6]);
    int rc=kryptolith_device_run(&req,&result,error,sizeof error);
    if(rc || result.id_kind!=3){fprintf(stderr,"Device authorization denied: %s\n",(const char *)error);return 1;}
    puts("Bound offline license valid.");return 0;
}
