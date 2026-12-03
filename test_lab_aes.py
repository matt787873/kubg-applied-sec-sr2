import json
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag

from lab_aes import MODES, Vault, b64, encode, seal, un64, unseal


class TestVault(unittest.TestCase):
    def test_round_trip_rotation_and_rejection(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'vault.json'
            vault = Vault(path, 'fictional password')
            old = vault.rotate(192)
            for mode in MODES:
                for plaintext in (b'', bytes(range(256)) * 19):
                    cipher = seal(vault.key(old), old, mode, plaintext)
                    self.assertNotEqual(cipher, seal(vault.key(old), old, mode, plaintext))
                    self.assertEqual(unseal(vault.key, cipher), plaintext)
                    damaged = json.loads(cipher)
                    data = un64(damaged['data'])
                    damaged['data'] = b64(data[:-1] + bytes([data[-1] ^ 1]))
                    with self.assertRaises((ValueError, InvalidTag)):
                        unseal(vault.key, encode(damaged))
                    invalid = json.loads(cipher)
                    invalid['header']['v'] = 99
                    with self.assertRaises(ValueError):
                        unseal(vault.key, encode(invalid))
            self.assertNotEqual(vault.rotate(), old)
            reloaded = Vault(path, 'fictional password')
            self.assertEqual(unseal(reloaded.key, cipher), plaintext)
            with self.assertRaises(InvalidTag):
                Vault(path, 'incorrect example pass')
            self.assertNotIn(b64(vault.key(old)).encode(), path.read_bytes())
