import os
import statistics
import time

from tests.test_integration import SecureTransferTests


def main():
    fixture = SecureTransferTests()
    fixture.setUp()
    try:
        sender = fixture.connect("bench_sender")
        receiver = fixture.connect("bench_receiver")
        rtts = []
        broadcasts = []
        for i in range(10):
            start = time.perf_counter()
            sender.list_users()
            rtts.append((time.perf_counter() - start) * 1000)
            start = time.perf_counter()
            text = f"Benchmark broadcast {i}"
            sender.broadcast(text)
            fixture.until(receiver, lambda: any(name == "bench_receiver" and kind == "message" and value.endswith(text) for name, kind, value in fixture.events))
            broadcasts.append((time.perf_counter() - start) * 1000)
        print(f"Mean LIST round-trip: {statistics.mean(rtts):.2f} ms")
        print(f"Mean broadcast delivery: {statistics.mean(broadcasts):.2f} ms")
        for size in (100 * 1024, 1024**2, 10 * 1024**2):
            path = fixture.root / f"benchmark-{size}.bin"
            path.write_bytes(os.urandom(size))
            for name, action in (("upload", lambda: sender.upload(path)), ("download", lambda: receiver.download(path.name))):
                start = time.perf_counter()
                action()
                duration = time.perf_counter() - start
                print(f"{size:,} bytes {name}: {duration:.3f} s, {size / 1024**2 / duration:.2f} MiB/s")
            start = time.perf_counter()
            sender.send_file("bench_receiver", path)
            target = receiver.download_dir / f"{path.stem} (1){path.suffix}"
            fixture.until(receiver, target.exists)
            duration = time.perf_counter() - start
            print(f"{size:,} bytes encrypted relay: {duration:.3f} s, {size / 1024**2 / duration:.2f} MiB/s")
    finally:
        fixture.doCleanups()


if __name__ == "__main__":
    main()
