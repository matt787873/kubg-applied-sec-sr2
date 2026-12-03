import json
import secrets
import statistics
import time
import tracemalloc

from lab_aes import MODES, seal, unseal


def measure():
    results = []
    for size in (1024, 131072, 1048576):
        data = secrets.token_bytes(size)
        key = secrets.token_bytes(32)
        for mode in MODES:
            seal(key, 'bench', mode, data)
            enc, dec = [], []
            for _ in range(7):
                start = time.perf_counter_ns()
                box = seal(key, 'bench', mode, data)
                middle = time.perf_counter_ns()
                clear = unseal(lambda _: key, box)
                end = time.perf_counter_ns()
                assert clear == data
                enc.append((middle - start) / 1_000_000)
                dec.append((end - middle) / 1_000_000)
            tracemalloc.start()
            unseal(lambda _: key, seal(key, 'bench', mode, data))
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            results.append({'bytes': size, 'mode': mode, 'seal_ms': round(statistics.median(enc), 3),
                            'open_ms': round(statistics.median(dec), 3), 'py_peak_kib': round(peak / 1024, 1)})
    return results


if __name__ == '__main__':
    print(json.dumps(measure(), indent=2))
