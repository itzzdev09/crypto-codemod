import ssl
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dh

# quantum-vulnerable asymmetric key generation
priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
curve = ec.generate_private_key(ec.SECP256R1())   # ECDSA signature
params = dh.generate_parameters(generator=2, key_size=2048)  # DH key-exchange

ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)  # legacy TLS (auto-fix)
