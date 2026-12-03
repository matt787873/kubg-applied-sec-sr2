import argparse
import base64
import getpass
import hashlib
import hmac
import json
import logging
import os
import secrets
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROUNDS = 600_000
DOMAIN = b'kubg-aes-v1'
MODES = ('gcm', 'cbc')
MAX_BYTES = 32 * 1024 * 1024


def b64(value):
    return base64.b64encode(value).decode('ascii')


def un64(value):
    return base64.b64decode(value, validate=True)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def replace_private(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        name = Path(temp.name)
        try:
            temp.write(data)
            temp.flush()
            os.fsync(temp.fileno())
            os.replace(name, path)
        finally:
            name.unlink(missing_ok=True)


class Vault:
    def __init__(self, path, password):
        self.path = Path(path)
        if self.path.exists():
            envelope = json.loads(self.path.read_bytes())
            self.salt = un64(envelope['salt'])
        else:
            envelope = None
            self.salt = secrets.token_bytes(16)
        if len(self.salt) != 16 or len(password) < 12:
            raise ValueError('Invalid vault salt or password shorter than 12 characters')
        self.kek = hashlib.pbkdf2_hmac('sha256', password.encode(), self.salt, ROUNDS)
        self.state = {'active': None, 'keys': {}}
        if envelope is not None:
            self.state = json.loads(AESGCM(self.kek).decrypt(
                un64(envelope['nonce']), un64(envelope['sealed']), DOMAIN + self.salt))

    def rotate(self, bits=256):
        if bits not in (128, 192, 256):
            raise ValueError('AES key must be 128, 192 or 256 bits')
        kid = secrets.token_hex(16)
        self.state['keys'][kid] = b64(secrets.token_bytes(bits // 8))
        self.state['active'] = kid
        nonce = secrets.token_bytes(12)
        sealed = AESGCM(self.kek).encrypt(nonce, encode(self.state), DOMAIN + self.salt)
        replace_private(self.path, encode({'salt': b64(self.salt), 'nonce': b64(nonce), 'sealed': b64(sealed)}))
        return kid

    def key(self, kid):
        return un64(self.state['keys'][kid])


def derive(master, salt, mode):
    if len(master) not in (16, 24, 32) or len(salt) != 16:
        raise ValueError('Invalid key or salt')
    return HKDF(algorithm=hashes.SHA256(), length=len(master) + 32, salt=salt,
                info=DOMAIN + mode.encode()).derive(master)


def seal(master, kid, mode, payload):
    if mode not in MODES or len(payload) > MAX_BYTES:
        raise ValueError('Invalid mode or oversized payload')
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(12 if mode == 'gcm' else 16)
    header = {'v': 1, 'key_id': kid, 'mode': mode, 'salt': b64(salt), 'iv': b64(iv)}
    aad = encode(header)
    keyset = derive(master, salt, mode)
    k = keyset[:len(master)]
    if mode == 'gcm':
        data = AESGCM(k).encrypt(iv, payload, aad)
    else:
        pad = padding.PKCS7(128).padder()
        enc = Cipher(algorithms.AES(k), modes.CBC(iv)).encryptor()
        data = enc.update(pad.update(payload) + pad.finalize()) + enc.finalize()
        data += hmac.digest(keyset[len(master):], aad + data, 'sha256')
    return encode({'header': header, 'data': b64(data)})


def unseal(key_lookup, container):
    if len(container) > (MAX_BYTES + 256) * 2:
        raise ValueError('Oversized container')
    envelope = json.loads(container)
    header = envelope['header']
    if set(header) != {'v', 'key_id', 'mode', 'salt', 'iv'} or header['v'] != 1:
        raise ValueError('Invalid header')
    mode = header['mode']
    if mode not in MODES:
        raise ValueError('Unsupported mode')
    iv = un64(header['iv'])
    if len(iv) != (12 if mode == 'gcm' else 16):
        raise ValueError('Invalid IV')
    master = key_lookup(header['key_id'])
    keyset = derive(master, un64(header['salt']), mode)
    k = keyset[:len(master)]
    aad = encode(header)
    data = un64(envelope['data'])
    if mode == 'gcm':
        return AESGCM(k).decrypt(iv, data, aad)
    auth = hmac.digest(keyset[len(master):], aad + data[:-32], 'sha256')
    if not hmac.compare_digest(data[-32:], auth):
        raise ValueError('Invalid MAC')
    dec = Cipher(algorithms.AES(k), modes.CBC(iv)).decryptor()
    unpad = padding.PKCS7(128).unpadder()
    return unpad.update(dec.update(data[:-32]) + dec.finalize()) + unpad.finalize()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--vault', type=Path, default=Path('vault.json'))
    parser.add_argument('--log', default='events.log')
    parser.add_argument('--bits', type=int, choices=(128, 192, 256), default=256)
    parser.add_argument('--mode', choices=MODES, default='gcm')
    parser.add_argument('action', choices=('rotate', 'seal', 'open', 'shell'))
    parser.add_argument('paths', nargs='*', type=Path)
    args = parser.parse_args()
    logging.basicConfig(filename=args.log, level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')

    def operation(action, paths, mode):
        try:
            if action == 'rotate' and not paths:
                print(vault.rotate(args.bits))
            elif action in ('seal', 'open') and len(paths) == 2:
                src, dst = paths
                if src.resolve() == dst.resolve():
                    raise ValueError('Use different input and output files')
                if src.stat().st_size > (MAX_BYTES if action == 'seal' else 2 * (MAX_BYTES + 256)):
                    raise ValueError('Input exceeds size limit')
                data = src.read_bytes()
                kid = vault.state['active']
                result = seal(vault.key(kid), kid, mode, data) if action == 'seal' else unseal(vault.key, data)
                replace_private(dst, result)
            else:
                raise ValueError('Expected rotate or seal/open INPUT OUTPUT')
            logging.info('action=%s result=ok', action)
        except Exception as exc:
            logging.warning('action=%s result=fail reason=%s', action, type(exc).__name__)
            raise

    try:
        vault = Vault(args.vault, getpass.getpass('Пароль сховища: '))
        if args.action == 'shell':
            import shlex
            mode = args.mode
            while True:
                fields = shlex.split(input('aes> '))
                if fields in ([], ['exit']):
                    return
                if len(fields) == 2 and fields[0] == 'mode' and fields[1] in MODES:
                    mode = fields[1]
                    continue
                try:
                    operation(fields[0], [Path(f) for f in fields[1:]], mode)
                except Exception as exc:
                    print(type(exc).__name__)
        else:
            operation(args.action, args.paths, args.mode)
    except Exception as exc:
        logging.warning('operation failed reason=%s', type(exc).__name__)
        parser.exit(1, f'Помилка: {type(exc).__name__}\n')


if __name__ == '__main__':
    main()
