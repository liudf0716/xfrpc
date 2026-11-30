
// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <limits.h>
#include <time.h>
#include <syslog.h>
#include "ssl_compat.h"


#include "crypto.h"
#include "config.h"
#include "common.h"
#include "debug.h"

/** 
 * Default salt value used for key derivation
 * NOTE: Must match frps golib DefaultSalt ("frp"), NOT the upstream golib v0.7.0
 * source default ("crypto"). The frps binary uses "frp" as the PBKDF2 salt.
 */
static const char *default_salt = "frp";

/**
 * Block size in bytes for AES-128 encryption (16 bytes = 128 bits)
 */
static const size_t block_size = 16;

/**
 * Global encoder instance used for encryption operations
 * Initialized by init_main_encoder()
 */
static struct frp_coder *main_encoder = NULL;

/**
 * Global decoder instance used for decryption operations
 * Initialized by init_main_decoder()
 */
static struct frp_coder *main_decoder = NULL;

/**
 * @brief Frees all resources associated with a frp_coder structure
 *
 * This helper function safely deallocates the memory used by a frp_coder
 * structure and its members (cipher_ctx, salt, and token).
 *
 * @param coder Pointer to the frp_coder structure to be freed
 */
static void free_frp_coder(struct frp_coder *coder)
{
	if (!coder) return;
	if (coder->cipher_ctx) {
		EVP_CIPHER_CTX_free((EVP_CIPHER_CTX *)coder->cipher_ctx);
		coder->cipher_ctx = NULL;
	}
	SAFE_FREE(coder->salt);
	SAFE_FREE(coder->token);
	SAFE_FREE(coder);
}

void crypto_reset_cipher_ctx(struct frp_coder *coder)
{
	if (coder && coder->cipher_ctx) {
		EVP_CIPHER_CTX_free((EVP_CIPHER_CTX *)coder->cipher_ctx);
		coder->cipher_ctx = NULL;
	}
}

/**
 * @brief Frees both main encoder and decoder instances
 *
 * This helper function releases the memory used by the global main_encoder
 * and main_decoder instances.
 */
static void free_all_frp_coders(void)
{
	if (main_encoder) {
		free_frp_coder(main_encoder);
		main_encoder = NULL;
	}

	if (main_decoder) {
		free_frp_coder(main_decoder);
		main_decoder = NULL;
	}
}

/**
 * @brief Cleans up all encryption/decryption resources
 *
 * This function performs complete cleanup of all crypto-related resources,
 * including the main encoder and decoder and their per-coder cipher contexts.
 * Should be called before program termination.
 */
void free_crypto_resources(void)
{
	free_all_frp_coders();
}

/**
 * @brief Returns the cipher block size
 *
 * This function returns the block size used for AES encryption/decryption.
 * Currently fixed at 16 bytes for AES-128.
 *
 * @return Size of the encryption block in bytes
 */
size_t get_block_size()
{
	return block_size;
}

/**
 * @brief Creates a new frp_coder instance
 *
 * This function allocates and initializes a new frp_coder structure with the
 * specified token and salt. It generates the encryption key and IV automatically.
 *
 * @param token Authentication token (will use empty string if NULL)
 * @param salt Salt value for key derivation
 * @return Pointer to new frp_coder instance, or NULL on allocation failure
 */
struct frp_coder *new_coder(const char *token, const char *salt)
{
	struct frp_coder *enc = calloc(1, sizeof(struct frp_coder));
	if (!enc) return NULL;

	enc->token = token ? strdup(token) : strdup("");
	enc->salt = salt ? strdup(salt) : NULL;
	
	if (!enc->token || !enc->salt) {
		free_frp_coder(enc);
		return NULL;
	}

	encrypt_key(enc->token, strlen(enc->token), enc->salt, enc->key, block_size);
	if (!encrypt_iv(enc->iv, block_size)) {
		/* never proceed with a deterministic all-zero IV */
		debug(LOG_ERR, "Failed to generate random IV");
		free_frp_coder(enc);
		return NULL;
	}
	return enc;
}

/**
 * @brief Creates a deep copy of a frp_coder instance
 *
 * This function creates a new frp_coder structure with identical contents
 * to the source coder, including new copies of the token and salt strings.
 *
 * @param coder Source frp_coder to clone
 * @return Pointer to cloned frp_coder instance, or NULL on allocation failure
 */
struct frp_coder *clone_coder(const struct frp_coder *coder)
{
	if (!coder) return NULL;

	struct frp_coder *enc = calloc(1, sizeof(struct frp_coder));
	if (!enc) return NULL;

	memcpy(enc, coder, sizeof(*coder));
	enc->cipher_ctx = NULL;
	enc->token = coder->token ? strdup(coder->token) : NULL;
	enc->salt = coder->salt ? strdup(coder->salt) : NULL;
	enc->iv_sent = 0;  /* fresh clone has not sent IV yet */

	if ((coder->token && !enc->token) || (coder->salt && !enc->salt)) {
		free_frp_coder(enc);
		return NULL;
	}

	return enc;
}

/**
 * @brief Initializes the main encoder instance
 *
 * This function initializes the main encoder used for encryption by either:
 * 1. Cloning the existing decoder if one exists, or
 * 2. Creating a new encoder using the authentication token from common config
 *
 * @return Pointer to the initialized main encoder instance
 */
struct frp_coder *init_main_encoder()
{
	if (main_encoder) {
		free_frp_coder(main_encoder);
		main_encoder = NULL;
	}
	if (main_decoder) {
		main_encoder = clone_coder(main_decoder);
		if (main_encoder) {
			/* The cloned decoder already carries the server's IV.
			 * Reusing it for our direction would be a CFB key+IV
			 * reuse (two-time pad), so generate a fresh IV here;
			 * it is transmitted to the server on the first write. */
			if (!encrypt_iv(main_encoder->iv, get_block_size())) {
				debug(LOG_ERR, "Failed to generate encoder IV");
				free_frp_coder(main_encoder);
				main_encoder = NULL;
			}
		}
	} else {
		struct common_conf *c_conf = get_common_config();
		main_encoder = new_coder(c_conf->auth_token, default_salt);
	}
	return main_encoder;
}

/**
 * @brief Initializes the main decoder instance
 *
 * This function creates a new decoder using the authentication token from 
 * common config and initializes it with the provided IV (initialization vector).
 *
 * @param iv Pointer to the initialization vector buffer (must be block_size bytes)
 * @return Pointer to the initialized main decoder instance
 */
struct frp_coder *init_main_decoder(const uint8_t *iv)
{
	struct common_conf *c_conf = get_common_config();
	if (!c_conf || !iv) {
		debug(LOG_ERR, "init_main_decoder: invalid parameters");
		return NULL;
	}
	if (main_decoder) {
		free_frp_coder(main_decoder);
		main_decoder = NULL;
	}
	main_decoder = new_coder(c_conf->auth_token, default_salt);
	if (!main_decoder) {
		debug(LOG_ERR, "init_main_decoder: new_coder failed");
		return NULL;
	}
	memcpy(main_decoder->iv, iv, block_size);
	return main_decoder;
}

/**
 * @brief Returns the main encoder instance
 *
 * This function provides access to the global main encoder used for encryption.
 *
 * @return Pointer to the main encoder instance, or NULL if not initialized
 */
struct frp_coder *get_main_encoder() 
{
	return main_encoder;
}

/**
 * @brief Returns the main decoder instance
 *
 * This function provides access to the global main decoder used for decryption.
 *
 * @return Pointer to the main decoder instance, or NULL if not initialized
 */
struct frp_coder *get_main_decoder()
{
	return main_decoder;
}

/**
 * @brief Checks if the main encoder is initialized
 *
 * This function verifies whether the main encoder has been properly initialized
 * and is ready for use.
 *
 * @return 1 if encoder is initialized, 0 otherwise
 */
int is_encoder_inited()
{
	return get_main_encoder() != NULL;
}

/**
 * @brief Checks if the main decoder is initialized
 *
 * This function verifies whether the main decoder has been properly initialized
 * and is ready for use.
 *
 * @return 1 if decoder is initialized, 0 otherwise
 */
int is_decoder_inited()
{
	return get_main_decoder() != NULL;
}

/**
 * @brief Generates an encryption key using PBKDF2-HMAC-SHA1
 *
 * This function derives a cryptographic key from a token and salt using
 * PBKDF2-HMAC-SHA1 with 64 iterations. The key length is fixed at 16 bytes
 * for AES-128.
 *
 * @param token The input token used as the password
 * @param token_len Length of the token
 * @param salt The salt value used in key derivation
 * @param key Buffer to store the generated key (must be at least block_size bytes)
 * @param block_size Size of the key to generate (should be 16 for AES-128)
 * @return Pointer to the generated key (same as key parameter)
 */
unsigned char *encrypt_key(const char *token, size_t token_len, const char *salt, 
			uint8_t *key, size_t block_size) 
{
	if (!token || !salt || !key || block_size != 16) {
		return NULL;
	}

	PKCS5_PBKDF2_HMAC(token, (int)token_len,
					  (const unsigned char *)salt, (int)strlen(salt),
					  64, EVP_sha1(), (int)block_size, key);
	return key;
}

/**
 * @brief Generates a random initialization vector (IV)
 *
 * This function creates a cryptographically secure IV by generating
 * random bytes between 1 and 255. The IV is used for AES-128-CFB
 * encryption.
 *
 * @param iv_buf Buffer to store the generated IV
 * @param iv_len Length of the IV to generate (must be >= block_size)
 * @return Pointer to the generated IV buffer, or NULL if parameters are invalid
 */
unsigned char *encrypt_iv(unsigned char *iv_buf, size_t iv_len)
{
	if (!iv_buf || iv_len < block_size) {
		return NULL;
	}

	if (RAND_bytes(iv_buf, iv_len) != 1) {
		debug(LOG_ERR, "Failed to generate random IV");
		return NULL;
	}

	return iv_buf;
}

/**
 * @brief Encrypts data using AES-128-CFB cipher
 *
 * This function encrypts data using AES-128-CFB cipher mode with no padding.
 * It uses a persistent EVP_CIPHER_CTX context (enc_ctx) for better performance
 * across multiple calls.
 *
 * @param src_data Pointer to the source data buffer to encrypt
 * @param srclen Length of the source data
 * @param encoder Pointer to the frp_coder structure containing key and IV
 * @param ret Address where the pointer to encrypted data will be stored
 * @return The length of the encrypted data, or 0 if encryption fails
 */
static EVP_CIPHER_CTX *ensure_cipher_ctx(struct frp_coder *coder,
					 const uint8_t *iv, int encrypt)
{
	int init_needed = (iv != NULL);
	EVP_CIPHER_CTX *ctx = (EVP_CIPHER_CTX *)coder->cipher_ctx;
	if (!ctx) {
		ctx = EVP_CIPHER_CTX_new();
		if (!ctx) {
			debug(LOG_ERR, "Failed to create cipher context");
			return NULL;
		}
		coder->cipher_ctx = ctx;
		init_needed = 1;
	}
	if (!init_needed)
		return ctx;

	const uint8_t *use_iv = iv ? iv : coder->iv;
	int init_ok = encrypt ?
		EVP_EncryptInit_ex(ctx, EVP_aes_128_cfb(),
				   NULL, coder->key, use_iv) :
		EVP_DecryptInit_ex(ctx, EVP_aes_128_cfb(),
				   NULL, coder->key, use_iv);
	if (!init_ok) {
		debug(LOG_ERR, "EVP cipher init error!");
		EVP_CIPHER_CTX_free(ctx);
		coder->cipher_ctx = NULL;
		return NULL;
	}
	return ctx;
}

static int run_cipher_update_final(EVP_CIPHER_CTX *ctx, int encrypt,
				   const uint8_t *in, size_t inlen,
				   uint8_t *outbuf, int *outlen)
{
	int tmplen = 0;
	int update_ok = encrypt ?
		EVP_EncryptUpdate(ctx, outbuf, &tmplen, in, (int)inlen) :
		EVP_DecryptUpdate(ctx, outbuf, &tmplen, in, (int)inlen);
	if (!update_ok) {
		debug(LOG_ERR, "EVP cipher update error!");
		return -1;
	}
	*outlen = tmplen;

	int final_ok = encrypt ?
		EVP_EncryptFinal_ex(ctx, outbuf + *outlen, &tmplen) :
		EVP_DecryptFinal_ex(ctx, outbuf + *outlen, &tmplen);
	if (!final_ok) {
		debug(LOG_ERR, "EVP cipher final error!");
		return -1;
	}
	*outlen += tmplen;
	return 0;
}

static size_t crypt_data_internal(const uint8_t *in, size_t inlen,
				  struct frp_coder *coder, const uint8_t *iv,
				  int encrypt, uint8_t **ret)
{
	int outlen = 0;

	if (!in || inlen == 0 || inlen > (size_t)INT_MAX || !coder || !ret) {
		debug(LOG_ERR, "Invalid input parameters");
		if (ret) *ret = NULL;
		return 0;
	}

	uint8_t *outbuf = calloc(1, inlen + 1);
	if (!outbuf) {
		debug(LOG_ERR, "Failed to allocate output buffer");
		*ret = NULL;
		return 0;
	}

	EVP_CIPHER_CTX *ctx = ensure_cipher_ctx(coder, iv, encrypt);
	if (!ctx || run_cipher_update_final(ctx, encrypt, in, inlen, outbuf, &outlen) != 0) {
		free(outbuf);
		*ret = NULL;
		return 0;
	}

	*ret = outbuf;
	return (size_t)outlen;
}

size_t encrypt_data(const uint8_t *src_data, size_t srclen,
		    struct frp_coder *encoder, uint8_t **ret)
{
	return crypt_data_internal(src_data, srclen, encoder, NULL, 1, ret);
}

size_t encrypt_data_with_iv(const uint8_t *src_data, size_t srclen,
			    struct frp_coder *encoder, const uint8_t *iv,
			    uint8_t **ret)
{
	if (!iv) {
		if (ret) *ret = NULL;
		return 0;
	}
	return crypt_data_internal(src_data, srclen, encoder, iv, 1, ret);
}

size_t decrypt_data(const uint8_t *enc_data, size_t enclen,
		    struct frp_coder *decoder, uint8_t **ret)
{
	return crypt_data_internal(enc_data, enclen, decoder, NULL, 0, ret);
}

size_t decrypt_data_with_iv(const uint8_t *enc_data, size_t enclen,
			    struct frp_coder *decoder, const uint8_t *iv,
			    uint8_t **ret)
{
	if (!iv) {
		if (ret) *ret = NULL;
		return 0;
	}
	return crypt_data_internal(enc_data, enclen, decoder, iv, 0, ret);
}

/**
 * @brief Frees a frp_coder structure and its members
 *
 * Safely frees cipher_ctx, token, salt, and the structure itself.
 *
 * @param encoder Pointer to the frp_coder structure to be freed. Can be NULL.
 */
void free_encoder(struct frp_coder *encoder)
{
	free_frp_coder(encoder);
}
