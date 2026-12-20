/* TEST ONLY: software RSA in a disposable process. Not an HSM, not a production
 * provider. Verifies Rust's C ABI and OAEP parameters against OpenSSL.
 * No provision/delete/token management API. The test owns its PEM fixture.
 */
#include <p11-kit/pkcs11.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/core_names.h>
#include <openssl/bn.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
static EVP_PKEY *key;
static int logged, search_class, found, mode;
static CK_RV initialize(CK_VOID_PTR unused){
    (void)unused;
    if(key)return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    const char *path=getenv("KLT_TEST_RSA_KEY");if(!path)return CKR_GENERAL_ERROR;
    FILE *f=fopen(path,"rb");if(!f)return CKR_GENERAL_ERROR;
    key=PEM_read_PrivateKey(f,NULL,NULL,NULL);fclose(f);
    return key?CKR_OK:CKR_GENERAL_ERROR;
}
static CK_RV finalize(CK_VOID_PTR unused){(void)unused;EVP_PKEY_free(key);key=NULL;logged=search_class=found=mode=0;return CKR_OK;}
static CK_RV open_session(CK_SLOT_ID slot,CK_FLAGS flags,CK_VOID_PTR application,CK_NOTIFY notify,CK_SESSION_HANDLE_PTR out){
    (void)application;(void)notify;if(slot!=7||flags!=CKF_SERIAL_SESSION)return CKR_SLOT_ID_INVALID;*out=42;return CKR_OK;
}
static CK_RV close_session(CK_SESSION_HANDLE s){return s==42?CKR_OK:CKR_SESSION_HANDLE_INVALID;}
static CK_RV login(CK_SESSION_HANDLE s,CK_USER_TYPE type,CK_UTF8CHAR_PTR pin,CK_ULONG len){
    if(s!=42||type!=CKU_USER)return CKR_ARGUMENTS_BAD;
    if(len!=11||memcmp(pin,"fixture-pin",11))return CKR_PIN_INCORRECT;
    logged=1;return CKR_OK;
}
static CK_RV logout(CK_SESSION_HANDLE s){(void)s;logged=0;return CKR_OK;}
static CK_RV find_init(CK_SESSION_HANDLE s,CK_ATTRIBUTE_PTR t,CK_ULONG len){
    if(s!=42||!logged||len!=3)return CKR_ARGUMENTS_BAD;search_class=found=0;
    for(CK_ULONG i=0;i<len;i++){
        if(t[i].type==CKA_CLASS&&t[i].ulValueLen==sizeof(CK_ULONG))search_class=(int)*(CK_ULONG*)t[i].pValue;
        if(t[i].type==CKA_ID&&(t[i].ulValueLen!=2||memcmp(t[i].pValue,"\1\2",2)))return CKR_ARGUMENTS_BAD;
    }
    return search_class==CKO_PUBLIC_KEY||search_class==CKO_PRIVATE_KEY?CKR_OK:CKR_ARGUMENTS_BAD;
}
static CK_RV find(CK_SESSION_HANDLE s,CK_OBJECT_HANDLE_PTR objects,CK_ULONG max,CK_ULONG_PTR count){
    if(s!=42||!search_class||max<1)return CKR_ARGUMENTS_BAD;
    if(found){*count=0;return CKR_OK;}
    objects[0]=search_class==CKO_PUBLIC_KEY?1:2;*count=1;found=1;
    if(getenv("KLT_TEST_DUPLICATE")&&max>=2){objects[1]=3;*count=2;}
    return CKR_OK;
}
static CK_RV find_final(CK_SESSION_HANDLE s){(void)s;search_class=found=0;return CKR_OK;}
static CK_RV value(CK_ATTRIBUTE_PTR a,const unsigned char *data,size_t size){
    if(a->pValue){if(a->ulValueLen<size)return CKR_BUFFER_TOO_SMALL;memcpy(a->pValue,data,size);}
    a->ulValueLen=size;return CKR_OK;
}
static CK_RV get_attr(CK_SESSION_HANDLE s,CK_OBJECT_HANDLE o,CK_ATTRIBUTE_PTR a,CK_ULONG count){
    if(s!=42||!logged||(o!=1&&o!=2)||count!=1)return CKR_ARGUMENTS_BAD;
    if(a->type==CKA_MODULUS||a->type==CKA_PUBLIC_EXPONENT){
        BIGNUM *bn=NULL;unsigned char bytes[512];const char *name=a->type==CKA_MODULUS?OSSL_PKEY_PARAM_RSA_N:OSSL_PKEY_PARAM_RSA_E;
        if(!EVP_PKEY_get_bn_param(key,name,&bn))return CKR_GENERAL_ERROR;int n=BN_num_bytes(bn);
        if(n<1||n>512){BN_free(bn);return CKR_GENERAL_ERROR;}BN_bn2bin(bn,bytes);BN_free(bn);return value(a,bytes,n);
    }
    CK_BBOOL b=CK_TRUE;
    switch(a->type){
        case CKA_TOKEN:case CKA_ENCRYPT:case CKA_PRIVATE:case CKA_SENSITIVE:case CKA_DECRYPT:case CKA_LOCAL:case CKA_NEVER_EXTRACTABLE:case CKA_ALWAYS_SENSITIVE:break;
        case CKA_EXTRACTABLE:b=getenv("KLT_TEST_EXTRACTABLE")?CK_TRUE:CK_FALSE;break;
        default:return CKR_ATTRIBUTE_TYPE_INVALID;
    }
    return value(a,&b,sizeof(b));
}
static CK_RV crypt_init(CK_SESSION_HANDLE s,CK_MECHANISM_PTR m,CK_OBJECT_HANDLE o,int decrypt){
    if(s!=42||!logged||o!=(decrypt?2:1)||m->mechanism!=CKM_RSA_PKCS_OAEP||m->ulParameterLen!=sizeof(CK_RSA_PKCS_OAEP_PARAMS))return CKR_MECHANISM_INVALID;
    CK_RSA_PKCS_OAEP_PARAMS *p=m->pParameter;
    if(p->hashAlg!=CKM_SHA256||p->mgf!=CKG_MGF1_SHA256||p->source!=CKZ_DATA_SPECIFIED||p->ulSourceDataLen!=0)return CKR_MECHANISM_PARAM_INVALID;
    mode=decrypt?2:1;return CKR_OK;
}
static CK_RV encrypt_init(CK_SESSION_HANDLE s,CK_MECHANISM_PTR m,CK_OBJECT_HANDLE o){return crypt_init(s,m,o,0);}
static CK_RV decrypt_init(CK_SESSION_HANDLE s,CK_MECHANISM_PTR m,CK_OBJECT_HANDLE o){return crypt_init(s,m,o,1);}
static CK_RV crypt(CK_SESSION_HANDLE s,CK_BYTE_PTR input,CK_ULONG len,CK_BYTE_PTR out,CK_ULONG_PTR out_len,int dec){
    if(s!=42||mode!=(dec?2:1))return CKR_OPERATION_NOT_INITIALIZED;mode=0;
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new(key,NULL);if(!ctx)return CKR_GENERAL_ERROR;
    size_t n=*out_len;int ok=(dec?EVP_PKEY_decrypt_init(ctx):EVP_PKEY_encrypt_init(ctx))>0
        &&EVP_PKEY_CTX_set_rsa_padding(ctx,RSA_PKCS1_OAEP_PADDING)>0
        &&EVP_PKEY_CTX_set_rsa_oaep_md(ctx,EVP_sha256())>0
        &&EVP_PKEY_CTX_set_rsa_mgf1_md(ctx,EVP_sha256())>0
        &&(dec?EVP_PKEY_decrypt(ctx,out,&n,input,len):EVP_PKEY_encrypt(ctx,out,&n,input,len))>0;
    EVP_PKEY_CTX_free(ctx);if(!ok)return CKR_ENCRYPTED_DATA_INVALID;*out_len=n;return CKR_OK;
}
static CK_RV encrypt(CK_SESSION_HANDLE s,CK_BYTE_PTR i,CK_ULONG n,CK_BYTE_PTR o,CK_ULONG_PTR m){return crypt(s,i,n,o,m,0);}
static CK_RV decrypt(CK_SESSION_HANDLE s,CK_BYTE_PTR i,CK_ULONG n,CK_BYTE_PTR o,CK_ULONG_PTR m){return crypt(s,i,n,o,m,1);}
static CK_FUNCTION_LIST functions={
 .version={2,40},.C_Initialize=initialize,.C_Finalize=finalize,.C_OpenSession=open_session,.C_CloseSession=close_session,
 .C_Login=login,.C_Logout=logout,.C_GetAttributeValue=get_attr,.C_FindObjectsInit=find_init,.C_FindObjects=find,.C_FindObjectsFinal=find_final,
 .C_EncryptInit=encrypt_init,.C_Encrypt=encrypt,.C_DecryptInit=decrypt_init,.C_Decrypt=decrypt
};
CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR out){*out=&functions;return CKR_OK;}
