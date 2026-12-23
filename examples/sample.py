import ssl

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, ec, padding, rsa

# RSA used for encryption: recorded ciphertext can be decrypted later
priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
box = priv.public_key().encrypt(
    b"secret",
    padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None),
)

# ECDSA signature
key = ec.generate_private_key(ec.SECP256R1())
sig = key.sign(b"msg", ec.ECDSA(hashes.SHA256()))

# finite-field key exchange
params = dh.generate_parameters(generator=2, key_size=2048)

# legacy TLS (auto-fix)
ctx = ssl.create_default_context()
ctx.minimum_version = ssl.TLSVersion.TLSv1_1
