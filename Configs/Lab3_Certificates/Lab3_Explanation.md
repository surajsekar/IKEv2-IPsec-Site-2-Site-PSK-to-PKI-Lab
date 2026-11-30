
# Lab 3 – Certificate-Based Authentication

## 1. Introduction

In Lab 3, we changed the VPN authentication from a Pre-Shared Key (PSK) to digital certificates.

Both Dubai and Australia routers use certificates to prove their identity before creating a secure connection.

## 2. What is a Certificate Authority (CA)?

A Certificate Authority is an organisation or system that creates and signs digital certificates.

In our project, we created our own CA using Python and the cryptography library.

The CA creates a root certificate and signs the certificate requests from both routers.

## 3. What is a CSR?

CSR means Certificate Signing Request.

It is a request created by a router to get a digital certificate.

Both Dubai and Australia routers create their own CSR. The CA checks each request and signs it.

## 4. Why do we use ECDSA P-384?

ECDSA is a digital signature algorithm.

Our project uses ECDSA with a P-384 key to authenticate the routers.

Each router creates its own private key. The private key stays on that router and is not shared.

## 5. Certificate Authentication Process

The process has the following steps:

1. Create the Root CA.
2. Generate a private key on each router.
3. Create a CSR on each router.
4. Send the CSR to the offline CA.
5. The CA signs the certificate requests.
6. Import the signed certificates into the routers.
7. Configure IKEv2 to use certificate authentication.
8. Check whether the VPN tunnel is working.

## 6. Checking the VPN Connection

We use the following commands to check the connection:

- `show crypto ikev2 sa detailed`
- `show crypto ipsec sa`

The IKEv2 command helps us check the security association and authentication details.

The IPsec command helps us check the encryption and decryption counters.

## 7. Security Precautions

- The CA private key must be kept safe.
- Private keys should not be shared with other devices.
- The CA private key should not be uploaded to GitHub.
- Router clocks must be correct because certificates have validity dates.
- The root CA certificate should be checked before accepting it.

## 8. Conclusion

In this lab, we moved from PSK authentication to certificate-based authentication.

Both routers use digital certificates to prove their identity.

This provides a different and more manageable way to authenticate the two campus gateways.
