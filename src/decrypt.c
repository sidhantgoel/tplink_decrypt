#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "md5.h"
#include "rsaVerify.h"

#define IMAGE_SIZE_LEN  (0x04)
#define IMAGE_SIZE_MD5  (0x10)
#define IMAGE_SIZE_PRODUCT  (0x1000)
#define IMAGE_SIZE_BASE (IMAGE_SIZE_LEN + IMAGE_SIZE_MD5 + IMAGE_SIZE_PRODUCT)

#define IMAGE_SIZE_MAX  (IMAGE_SIZE_BASE + 0x800 + NM_FLASH_SIZE)
#define IMAGE_SIZE_MIN  (IMAGE_SIZE_BASE + 0x800)

#define IMAGE_SIZE_FWTYPE	(IMAGE_SIZE_LEN + IMAGE_SIZE_MD5)
#define IMAGE_SIZE_RSA_SIG	(IMAGE_SIZE_FWTYPE + 0x11C)
#define IMAGE_SIZE_RSA_VER  (IMAGE_SIZE_RSA_SIG - 0x20)
#define IMAGE_LEN_RSA_SIG	0x80
#define IMAGE_LEN_RSA2048_SIG   0x100

static unsigned char l_rsaPubKey[] = "BgIAAACkAABSU0ExAAQAAAEAAQD9lxDCQ5DFNSYJBriTmTmZlEMYVgGcZTO+AIwm" \
				"dVjhaeJI6wWtN7DqCaHQlOqJ2xvKNrLB+wA1NxUh7VDViymotq/+9QDf7qEtJHmesji" \
				"rvPN6Hfrf+FO4/hmjbVXgytHORxGta5KW4QHVIwyMSVPOvMC4A5lFIh+D1kJW5GXWtA==";

static unsigned char l_rsa2048PubKey[] = "BgIAAAwkAABSU0ExAAgAAAEAAQCdocMdSvAkLmNelNXLolhx4/OqVrxm6g1XCIlMdTgWAAbA4GkS" \
				"ZbU4juBCWdUgc7oYCinkzpjttbZpFY1FS1GfYAiga2S9czL3tB2+7YMcwozwXW504nXGEJ5Shmvv" \
				"Zy6iu/N54hFauwram8Sbc7ax1sJ1rRA78jWz7i1mX/AeIPgWw336DQeYhAyZlFjVGkyFK1miLDgD" \
				"eMmejJVZu3v3iu6VyuyVSGngRP+RyROzjvefY45kBM3h+2HM9oF3BkeUvS6TMasCmgMQEepVOLLc" \
				"gbPlogmpxxlFRxTm0sjyIIhMj422ClU06ze31E+TBwtFiagwfw85f+gqzsOIo8e2";

void handleErrors() {
    fprintf(stderr, "An error occurred during the decryption process.\n");
    exit(EXIT_FAILURE);
}

static int handle_fw_cloud(unsigned char *buf, int buf_len)
{	
	unsigned char md5_dig[IMAGE_SIZE_MD5] = {0};
	unsigned char sig_buf[IMAGE_LEN_RSA2048_SIG] = {0};
	unsigned char tmp_rsa_sig[IMAGE_LEN_RSA2048_SIG] = {0};
	int siglen = (buf[IMAGE_SIZE_RSA_VER + 2] == 2) ? IMAGE_LEN_RSA2048_SIG : IMAGE_LEN_RSA_SIG;
	int ret = 0;

	/*backup data*/
	memcpy(tmp_rsa_sig,buf + IMAGE_SIZE_RSA_SIG,siglen);
	memcpy(sig_buf, buf + IMAGE_SIZE_RSA_SIG, siglen);

	/* fill with 0x0 */
	memset(buf + IMAGE_SIZE_RSA_SIG, 0x0, siglen);

	if (siglen == IMAGE_LEN_RSA2048_SIG) {
		printf("RSA2048 PSS\r\n");
		ret = rsaVerifyPSSSignByBase64EncodePublicKeyBlob(l_rsa2048PubKey, strlen((char *)l_rsa2048PubKey),
			buf + IMAGE_SIZE_FWTYPE, buf_len - IMAGE_SIZE_FWTYPE, sig_buf, siglen);
	} else {
		printf("RSA1024 PKCS\r\n");
		md5(buf + IMAGE_SIZE_FWTYPE, buf_len - IMAGE_SIZE_FWTYPE, md5_dig);

		ret = rsaVerifySignByBase64EncodePublicKeyBlob(l_rsaPubKey, strlen((char *)l_rsaPubKey),
					md5_dig, IMAGE_SIZE_MD5, sig_buf, IMAGE_LEN_RSA_SIG);
	}

	memcpy(buf + IMAGE_SIZE_RSA_SIG, tmp_rsa_sig, siglen);

	return ret;
}

void decrypt(const char *inputFile, const char *outputFile) {
    unsigned char *salt = NULL;
    FILE *in = fopen(inputFile, "rb");
    fseek(in, 0, SEEK_END);
    int insize = ftell(in);
    unsigned char *indata = (unsigned char *)malloc(insize);
    fseek(in, 0, SEEK_SET);
    fread(indata, 1, insize, in);
    fclose(in);
    int ret = handle_fw_cloud(indata, insize);
    if (ret == 0) {
        fprintf(stderr, "Failed to verify and decrypt the firmware file.\n");
        free(indata);
        return;
    }
    FILE *out = fopen(outputFile, "wb");
    fwrite(indata, 1, insize, out);
    fclose(out);
    printf("Decryption completed successfully.\n");
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <input file> <output file>\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *inputFile = argv[1];
    const char *outputFile = argv[2];

    decrypt(inputFile, outputFile);

    return EXIT_SUCCESS;
}