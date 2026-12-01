"""Microphone capture, speaker playback, and WAV helpers.

Audio format used on the wire: 16 kHz, mono, signed 16-bit PCM.
"""
import queue
import threading
import wave

import numpy as np
import sounddevice as sd

SAMPLE_RATE = 16000
CHANNELS = 1
CHUNK = 1024
DTYPE = "int16"


class AudioCapture:
    def __init__(self, on_chunk, sample_rate=SAMPLE_RATE, chunk_frames=CHUNK,
                 device=None):
        self.on_chunk = on_chunk
        self.sample_rate = sample_rate
        self.chunk_frames = chunk_frames
        self.device = device
        self._stream = None
        self._running = False

    def start(self):
        if self._running:
            return
        self._running = True
        self._stream = sd.InputStream(
            samplerate=self.sample_rate,
            channels=CHANNELS,
            dtype=DTYPE,
            blocksize=self.chunk_frames,
            device=self.device,
            callback=self._callback,
        )
        self._stream.start()

    def stop(self):
        self._running = False
        stream = self._stream
        self._stream = None
        if stream is not None:
            try:
                stream.stop()
                stream.close()
            except Exception:
                pass

    def _callback(self, indata, _frames, _time_info, _status):
        if self._running:
            self.on_chunk(np.copy(indata).astype(DTYPE).tobytes())


class AudioPlayer:
    def __init__(self, sample_rate=SAMPLE_RATE, device=None):
        self.sample_rate = sample_rate
        self.device = device
        self._stream = None
        self._queue = queue.Queue(maxsize=64)
        self._running = False
        self._thread = None

    def start(self):
        if self._running:
            return
        self._running = True
        self._stream = sd.OutputStream(
            samplerate=self.sample_rate,
            channels=CHANNELS,
            dtype=DTYPE,
            device=self.device,
        )
        self._stream.start()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
        stream = self._stream
        self._stream = None
        if stream is not None:
            try:
                stream.stop()
                stream.close()
            except Exception:
                pass

    def play(self, chunk):
        if self._running:
            try:
                self._queue.put_nowait(chunk)
            except queue.Full:
                pass

    def _loop(self):
        while self._running:
            chunk = self._queue.get()
            if chunk is None:
                break
            try:
                arr = np.frombuffer(chunk, dtype=DTYPE).reshape(-1, CHANNELS)
                self._stream.write(arr)
            except Exception:
                pass


class WavWriter:
    """Thread-safe writer for received audio (useful for a 1-minute message)."""

    def __init__(self, path, sample_rate=SAMPLE_RATE, channels=CHANNELS):
        self.path = path
        self._lock = threading.Lock()
        self._wave = wave.open(path, "wb")
        self._wave.setnchannels(channels)
        self._wave.setsampwidth(2)
        self._wave.setframerate(sample_rate)

    def write(self, chunk):
        with self._lock:
            self._wave.writeframes(chunk)

    def close(self):
        with self._lock:
            try:
                self._wave.close()
            except Exception:
                pass


def read_wav_as_pcm16k(path):
    """Read a PCM WAV file and return mono 16 kHz int16 bytes."""
    with wave.open(path, "rb") as wf:
        channels = wf.getnchannels()
        sample_width = wf.getsampwidth()
        rate = wf.getframerate()
        frames = wf.readframes(wf.getnframes())

    if sample_width != 2:
        raise ValueError("WAV file must be 16-bit PCM")

    samples = np.frombuffer(frames, dtype=np.int16)
    if channels > 1:
        samples = samples.reshape(-1, channels).mean(axis=1).astype(np.int16)

    if rate != SAMPLE_RATE and len(samples):
        duration = len(samples) / float(rate)
        new_len = max(1, int(duration * SAMPLE_RATE))
        old_x = np.linspace(0.0, 1.0, len(samples), endpoint=False)
        new_x = np.linspace(0.0, 1.0, new_len, endpoint=False)
        samples = np.interp(new_x, old_x, samples).astype(np.int16)

    return samples.tobytes()


def list_devices():
    return sd.query_devices()


def default_devices():
    return sd.default.device
