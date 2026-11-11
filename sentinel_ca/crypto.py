"""
Cryptography-related tasks for Sentinel:CA
"""

import datetime
import logging
import sys

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# to setup logger handlers
import sn

from .exceptions import CASetupError, CARequestClientError

logger = logging.getLogger("ca")


ALLOWED_HASHES = {
    "sha224",
    "sha256",
    "sha384",
    "sha512",
}

# The HashAlgorithm instance used to sign the certificates
DEFAULT_SIGNING_HASH = hashes.SHA256()


def utcnow():
    """Timezone-aware current UTC time."""
    return datetime.datetime.now(datetime.timezone.utc)


def build_aki(issuer):
    try:
        # construct AKI from issuer Subject Key Identifier if it has some
        ski = issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)

    except x509.ExtensionNotFound:
        # construct AKI from public key if issuer does not have SKI
        public_key = issuer.public_key()
        aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key)

    return aki


def build_subject(identity):
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, identity),
    ])


def build_client_cert(csr, serial_number, subject, issuer, aki, not_before, not_after):
    # Generate v1 cert (without extensions) ----------
    cert = x509.CertificateBuilder(
            issuer_name=issuer,
            subject_name=subject,
            public_key=csr.public_key(),
            serial_number=serial_number,
            not_valid_before=not_before,
            not_valid_after=not_after,
    )

    # Add needed extensions --------------------------
    # key identifiers
    cert = cert.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
            critical=False
    )
    cert = cert.add_extension(
            aki,
            critical=False
    )

    # critical Basic Constraints
    cert = cert.add_extension(
            x509.BasicConstraints(
                    ca=False,
                    path_length=None
            ),
            critical=True
    )

    # "Digital Signature" Key Usage
    cert = cert.add_extension(
            x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False
            ),
            critical=False
    )

    # "Client" ExtendedKeyUsage
    cert = cert.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False
    )

    return cert


def cert_from_bytes(cert_bytes):
    return x509.load_pem_x509_certificate(
            data=cert_bytes,
            backend=default_backend()
    )


def cert_from_file(file_name):
    with open(file_name, 'rb') as f:
        return x509.load_pem_x509_certificate(
                data=f.read(),
                backend=default_backend()
        )


def csr_from_str(csr_str):
    try:
        # construct x509 request from PEM string
        csr_data = bytes(csr_str, encoding='utf-8')
        csr = x509.load_pem_x509_csr(
                data=csr_data,
                backend=default_backend()
        )
    except (UnicodeEncodeError, ValueError):
        raise CARequestClientError("Invalid CSR format")

    return csr


def check_cert_private_key_match(cert, key):
    cert_key = cert.public_key()
    public_key = key.public_key()

    if public_key.public_numbers() != cert_key.public_numbers():
        raise CASetupError("Private key does not match with certificate public key")


def check_cert_valid_dates(cert):
    now = utcnow()
    if now < cert.not_valid_before_utc:
        raise CASetupError("Certificate is not valid yet")

    if cert.not_valid_after_utc < now:
        raise CASetupError("Certificate is expired")


def check_cert_basic_constraints(cert):
    try:
        ext = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound:
        raise CASetupError("Certificate does not have Basic Constraints extension")

    if not ext.value.ca:
        raise CASetupError("Certificate is not a CA cert")


def check_cert_key_usage(cert):
    try:
        ext = cert.extensions.get_extension_for_class(x509.KeyUsage)
    except x509.ExtensionNotFound:
        raise CASetupError("Certificate does not have Key Usage extension")

    if not ext.value.key_cert_sign:
        raise CASetupError("CA key usage does not allow cert signing")


def check_cert_subject_key_identifier(cert):
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    except x509.ExtensionNotFound:
        raise CASetupError("Certificate does not have Subject Key Identifier extension")


def check_cert(cert, key):
    check_cert_private_key_match(cert, key)
    check_cert_basic_constraints(cert)
    check_cert_key_usage(cert)
    check_cert_subject_key_identifier(cert)
    check_cert_valid_dates(cert)


def check_csr_common_name(csr, identity):
    common_names = csr.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    if len(common_names) != 1:
        raise CARequestClientError("CSR has not exactly one CommonName")

    common_name = common_names[0].value
    if common_name != identity:
        raise CARequestClientError("CSR CommonName ({}) does not match desired identity".format(common_name))


def check_csr_hash(csr):
    h = csr.signature_hash_algorithm
    if h is None:
        raise CARequestClientError("CSR signature algorithm without explicit hash is not allowed")
    if h.name not in ALLOWED_HASHES:
        raise CARequestClientError("CSR is signed with not allowed hash ({})".format(h.name))


def check_csr_signature(csr):
    if not csr.is_signature_valid:
        raise CARequestClientError("Request signature is not valid")


def check_csr(csr, device_id):
    check_csr_common_name(csr, device_id)
    check_csr_hash(csr)
    check_csr_signature(csr)


def get_cert_bytes(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def get_entity_common_name(entity):
    try:
        common_name = entity.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except Exception:
        # catch all Exceptions as the x509 certificate interface is not so clean
        logger.exception("Common name is not present")
        common_name = "N/A"

    return common_name


def get_cert_common_name(cert):
    return get_entity_common_name(cert.subject)


def get_issuer_common_name(cert):
    return get_entity_common_name(cert.issuer)


def key_from_file(file_name, password=None):
    with open(file_name, 'rb') as f:
        return serialization.load_pem_private_key(
                data=f.read(),
                password=password,
                backend=default_backend()
        )


def key_match(csr, cert):
    return cert.public_key().public_numbers() == csr.public_key().public_numbers()


def random_serial_number():
    return x509.random_serial_number()


def sign_cert(cert, key, hash_algorithm=DEFAULT_SIGNING_HASH):
    return cert.sign(key, hash_algorithm, default_backend())
