"""Create a private test root and server certificate for the isolated XP guest."""
from datetime import datetime, timedelta, timezone
import ipaddress
from pathlib import Path
import argparse
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

def issue(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=False)
    now = datetime.now(timezone.utc)
    authority = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'QuoolAI private guest test root')])
    for ca in (True, False):
        key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name = authority if ca else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'10.0.2.100')])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(authority)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now-timedelta(days=7)).not_valid_after(now+timedelta(days=30))
                .add_extension(x509.BasicConstraints(ca=ca,path_length=None),critical=True))
        if ca:
            root = key
            cert = cert.add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),critical=True)
        else:
            cert = cert.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('10.0.2.100'))]),False)
            cert = cert.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False)
            private = path/'server.key'
            private.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
            private.chmod(0o600)
        (path/('ca.pem' if ca else 'server.pem')).write_bytes(cert.sign(root,hashes.SHA256()).public_bytes(serialization.Encoding.PEM))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('directory',type=Path); issue(p.parse_args().directory)
