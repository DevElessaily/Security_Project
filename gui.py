"""Tkinter GUI for the CS401 secure audio project."""
import os
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, scrolledtext, ttk

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from audio import AudioCapture, AudioPlayer, read_wav_as_pcm16k
from mitm.mitm_proxy import MITMProxy
from network.tcp_receiver import TCPReceiver
from network.tcp_sender import TCPSender
from network.udp_broadcast import UDPSender
from network.udp_receiver import UDPReceiver

APP_TITLE = "CS401 Secure Audio - RSA + AES + HMAC"
DEFAULT_PORT = 12347
DEFAULT_MITM_PORT = 12348
DEFAULT_PSK = "secret"


class App:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("760x640")

        self.log_queue = queue.Queue()
        self.status_queue = queue.Queue()
        self.sender = None
        self.receiver = None
        self.mitm = None
        self.capture = None
        self.player = None
        self._wav_thread = None

        self._build()
        self._poll_log()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------
    def _build(self):
        header = ttk.Label(
            self.root,
            text=(
                "TCP: RSA-1024 handshake -> AES-256-CBC -> HMAC-SHA256    |    "
                "UDP: PSK -> AES-256-CBC -> HMAC-SHA256"
            ),
            anchor="center",
        )
        header.pack(fill="x", padx=8, pady=(8, 4))

        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=8, pady=4)

        self.sender_tab = ttk.Frame(notebook)
        self.receiver_tab = ttk.Frame(notebook)
        self.mitm_tab = ttk.Frame(notebook)
        notebook.add(self.sender_tab, text="Sender (Laptop S)")
        notebook.add(self.receiver_tab, text="Receiver (Laptop R)")
        notebook.add(self.mitm_tab, text="MITM (Laptop M)")

        self._build_sender_tab()
        self._build_receiver_tab()
        self._build_mitm_tab()

        self.log = scrolledtext.ScrolledText(
            self.root, height=14, state="disabled", wrap="word"
        )
        self.log.pack(fill="both", expand=True, padx=8, pady=(4, 8))

    def _build_sender_tab(self):
        frame = self.sender_tab
        for col in (1, 3):
            frame.columnconfigure(col, weight=1)

        ttk.Label(frame, text="Mode").grid(row=0, column=0, sticky="w", padx=6, pady=4)
        self.sender_mode = ttk.Combobox(
            frame, values=["TCP (1:1)", "UDP (broadcast)"], width=20, state="readonly"
        )
        self.sender_mode.current(0)
        self.sender_mode.grid(row=0, column=1, sticky="w")

        ttk.Label(frame, text="Receiver IP / hosts").grid(
            row=1, column=0, sticky="w", padx=6, pady=4
        )
        self.sender_host = ttk.Entry(frame, width=28)
        self.sender_host.insert(0, "127.0.0.1")
        self.sender_host.grid(row=1, column=1, sticky="we")

        ttk.Label(frame, text="Port").grid(row=2, column=0, sticky="w", padx=6, pady=4)
        self.sender_port = ttk.Entry(frame, width=12)
        self.sender_port.insert(0, str(DEFAULT_PORT))
        self.sender_port.grid(row=2, column=1, sticky="w")

        ttk.Label(frame, text="PSK (UDP only)").grid(
            row=3, column=0, sticky="w", padx=6, pady=4
        )
        self.sender_psk = ttk.Entry(frame, width=20)
        self.sender_psk.insert(0, DEFAULT_PSK)
        self.sender_psk.grid(row=3, column=1, sticky="w")

        ttk.Button(frame, text="Start Sender", command=self.start_sender).grid(
            row=4, column=0, padx=6, pady=8, sticky="we"
        )
        ttk.Button(frame, text="Stop Sender", command=self.stop_sender).grid(
            row=4, column=1, padx=6, pady=8, sticky="we"
        )
        ttk.Button(frame, text="Start Mic", command=self.start_mic).grid(
            row=5, column=0, padx=6, pady=4, sticky="we"
        )
        ttk.Button(frame, text="Stop Mic", command=self.stop_mic).grid(
            row=5, column=1, padx=6, pady=4, sticky="we"
        )
        ttk.Button(frame, text="Send WAV message...", command=self.send_wav).grid(
            row=6, column=0, columnspan=2, padx=6, pady=4, sticky="we"
        )
        self.sender_status = ttk.Label(frame, text="idle")
        self.sender_status.grid(row=7, column=0, columnspan=2, sticky="w", padx=6, pady=6)

    def _build_receiver_tab(self):
        frame = self.receiver_tab
        for col in (1, 3):
            frame.columnconfigure(col, weight=1)

        ttk.Label(frame, text="Mode").grid(row=0, column=0, sticky="w", padx=6, pady=4)
        self.receiver_mode = ttk.Combobox(
            frame, values=["TCP (1:1)", "UDP (broadcast)"], width=20, state="readonly"
        )
        self.receiver_mode.current(0)
        self.receiver_mode.grid(row=0, column=1, sticky="w")

        ttk.Label(frame, text="Listen port").grid(
            row=1, column=0, sticky="w", padx=6, pady=4
        )
        self.receiver_port = ttk.Entry(frame, width=12)
        self.receiver_port.insert(0, str(DEFAULT_PORT))
        self.receiver_port.grid(row=1, column=1, sticky="w")

        ttk.Label(frame, text="PSK (UDP only)").grid(
            row=2, column=0, sticky="w", padx=6, pady=4
        )
        self.receiver_psk = ttk.Entry(frame, width=20)
        self.receiver_psk.insert(0, DEFAULT_PSK)
        self.receiver_psk.grid(row=2, column=1, sticky="w")

        ttk.Button(frame, text="Start Receiver", command=self.start_receiver).grid(
            row=3, column=0, padx=6, pady=8, sticky="we"
        )
        ttk.Button(frame, text="Stop Receiver", command=self.stop_receiver).grid(
            row=3, column=1, padx=6, pady=8, sticky="we"
        )
        self.receiver_status = ttk.Label(frame, text="idle")
        self.receiver_status.grid(
            row=4, column=0, columnspan=2, sticky="w", padx=6, pady=6
        )

        note = ttk.Label(
            frame,
            text=(
                "TCP receiver generates an RSA-1024 key pair on start. "
                "The sender must be started after the receiver is listening."
            ),
            wraplength=620,
        )
        note.grid(row=5, column=0, columnspan=2, sticky="w", padx=6, pady=6)

    def _build_mitm_tab(self):
        frame = self.mitm_tab
        for col in (1, 3):
            frame.columnconfigure(col, weight=1)

        ttk.Label(frame, text="Listen port").grid(
            row=0, column=0, sticky="w", padx=6, pady=4
        )
        self.mitm_listen = ttk.Entry(frame, width=12)
        self.mitm_listen.insert(0, str(DEFAULT_MITM_PORT))
        self.mitm_listen.grid(row=0, column=1, sticky="w")

        ttk.Label(frame, text="Target host (receiver IP)").grid(
            row=1, column=0, sticky="w", padx=6, pady=4
        )
        self.mitm_target_host = ttk.Entry(frame, width=28)
        self.mitm_target_host.insert(0, "127.0.0.1")
        self.mitm_target_host.grid(row=1, column=1, sticky="we")

        ttk.Label(frame, text="Target port").grid(
            row=2, column=0, sticky="w", padx=6, pady=4
        )
        self.mitm_target_port = ttk.Entry(frame, width=12)
        self.mitm_target_port.insert(0, str(DEFAULT_PORT))
        self.mitm_target_port.grid(row=2, column=1, sticky="w")

        ttk.Label(frame, text="Mode").grid(row=3, column=0, sticky="w", padx=6, pady=4)
        self.mitm_mode = ttk.Combobox(
            frame, values=["passive", "active", "drop"], width=20, state="readonly"
        )
        self.mitm_mode.current(0)
        self.mitm_mode.grid(row=3, column=1, sticky="w")

        ttk.Label(frame, text="Tamper / drop rate").grid(
            row=4, column=0, sticky="w", padx=6, pady=4
        )
        self.mitm_rate = ttk.Entry(frame, width=12)
        self.mitm_rate.insert(0, "0.3")
        self.mitm_rate.grid(row=4, column=1, sticky="w")

        ttk.Button(frame, text="Start MITM", command=self.start_mitm).grid(
            row=5, column=0, padx=6, pady=8, sticky="we"
        )
        ttk.Button(frame, text="Stop MITM", command=self.stop_mitm).grid(
            row=5, column=1, padx=6, pady=8, sticky="we"
        )
        self.mitm_status = ttk.Label(frame, text="idle")
        self.mitm_status.grid(row=6, column=0, columnspan=2, sticky="w", padx=6, pady=6)

        note = ttk.Label(
            frame,
            text=(
                "Passive = clean relay. Active = flips bytes, so the receiver "
                "logs HMAC verification failed. Drop = removes frames."
            ),
            wraplength=620,
        )
        note.grid(row=7, column=0, columnspan=2, sticky="w", padx=6, pady=6)

    # ------------------------------------------------------------------
    # Logging helpers
    # ------------------------------------------------------------------
    def logmsg(self, message):
        self.log_queue.put(str(message))

    def _poll_log(self):
        try:
            while True:
                message = self.log_queue.get_nowait()
                self.log.config(state="normal")
                self.log.insert("end", message + "\n")
                self.log.see("end")
                self.log.config(state="disabled")
        except queue.Empty:
            pass

        try:
            while True:
                label, message = self.status_queue.get_nowait()
                label.config(text=message)
        except queue.Empty:
            pass

        self.root.after(100, self._poll_log)

    def _status_callback(self, label, prefix):
        def callback(message):
            message = str(message)
            self.logmsg(f"{prefix} {message}")
            self.status_queue.put((label, message))
        return callback

    @staticmethod
    def _port(entry):
        value = int(entry.get().strip())
        if not 0 < value < 65536:
            raise ValueError("port must be 1..65535")
        return value

    # ------------------------------------------------------------------
    # Sender
    # ------------------------------------------------------------------
    def start_sender(self):
        if self.sender is not None:
            self.stop_sender()
        try:
            host = self.sender_host.get().strip()
            port = self._port(self.sender_port)
            mode = self.sender_mode.get()
            psk = self.sender_psk.get().strip()
            status = self._status_callback(self.sender_status, "[sender]")

            if not host:
                raise ValueError("receiver IP/host is required")

            if "UDP" in mode:
                self.sender = UDPSender(
                    broadcast_addr=host, port=port, passphrase=psk, on_status=status
                )
            else:
                self.sender = TCPSender(
                    host=host, port=port, passphrase=psk, on_status=status
                )
            self.sender.start()
            self.logmsg(f"sender started: {mode} -> {host}:{port}")
        except Exception as ex:
            self.logmsg(f"sender start failed: {ex}")

    def stop_sender(self):
        self.stop_mic()
        if self.sender is not None:
            self.sender.stop()
            self.sender = None
            self.logmsg("sender stopped")

    def start_mic(self):
        if self.sender is None:
            self.logmsg("start sender first")
            return
        if self.capture is not None:
            return
        try:
            self.capture = AudioCapture(on_chunk=lambda chunk: self.sender.enqueue(chunk))
            self.capture.start()
            self.logmsg("microphone started")
        except Exception as ex:
            self.capture = None
            self.logmsg(f"microphone error: {ex}")

    def stop_mic(self):
        if self.capture is not None:
            self.capture.stop()
            self.capture = None
            self.logmsg("microphone stopped")

    def send_wav(self):
        if self.sender is None:
            self.logmsg("start sender first")
            return
        if self._wav_thread is not None and self._wav_thread.is_alive():
            self.logmsg("a WAV message is already being sent")
            return

        path = filedialog.askopenfilename(
            title="Select a WAV voice message",
            filetypes=[("WAV audio", "*.wav"), ("All files", "*.*")],
        )
        if not path:
            return

        def worker():
            try:
                pcm = read_wav_as_pcm16k(path)
                chunk_bytes = 1024 * 2
                self.logmsg(f"sending WAV message: {os.path.basename(path)}")
                for offset in range(0, len(pcm), chunk_bytes):
                    if self.sender is None:
                        break
                    self.sender.enqueue(pcm[offset:offset + chunk_bytes])
                    time.sleep(1024 / 16000.0)
                self.logmsg("WAV message queued completely")
            except Exception as ex:
                self.logmsg(f"WAV send failed: {ex}")
            finally:
                self._wav_thread = None

        self._wav_thread = threading.Thread(target=worker, daemon=True)
        self._wav_thread.start()

    # ------------------------------------------------------------------
    # Receiver
    # ------------------------------------------------------------------
    def start_receiver(self):
        if self.receiver is not None:
            self.stop_receiver()
        player_was_none = self.player is None
        try:
            port = self._port(self.receiver_port)
            mode = self.receiver_mode.get()
            psk = self.receiver_psk.get().strip()
            status = self._status_callback(self.receiver_status, "[receiver]")

            if self.player is None:
                self.player = AudioPlayer()
                self.player.start()

            if "UDP" in mode:
                self.receiver = UDPReceiver(
                    port=port, passphrase=psk,
                    on_audio=lambda chunk: self.player.play(chunk),
                    on_status=status,
                )
            else:
                self.receiver = TCPReceiver(
                    port=port, passphrase=psk,
                    on_audio=lambda chunk: self.player.play(chunk),
                    on_status=status,
                )
            self.receiver.start()
            self.logmsg(f"receiver started: {mode} on port {port}")
        except Exception as ex:
            if player_was_none and self.player is not None:
                self.player.stop()
                self.player = None
            self.logmsg(f"receiver start failed: {ex}")

    def stop_receiver(self):
        if self.receiver is not None:
            self.receiver.stop()
            self.receiver = None
            self.logmsg("receiver stopped")
        if self.player is not None:
            self.player.stop()
            self.player = None

    # ------------------------------------------------------------------
    # MITM
    # ------------------------------------------------------------------
    def start_mitm(self):
        if self.mitm is not None:
            self.stop_mitm()
        try:
            listen_port = self._port(self.mitm_listen)
            target_host = self.mitm_target_host.get().strip()
            target_port = self._port(self.mitm_target_port)
            mode = self.mitm_mode.get().strip()
            rate = float(self.mitm_rate.get().strip())
            if not 0.0 <= rate <= 1.0:
                raise ValueError("tamper/drop rate must be between 0 and 1")
            if not target_host:
                raise ValueError("target host is required")

            self.mitm = MITMProxy(
                listen_port=listen_port,
                target_host=target_host,
                target_port=target_port,
                mode=mode,
                tamper_rate=rate,
                on_log=self._status_callback(self.mitm_status, "[mitm]"),
            )
            self.mitm.start()
            self.logmsg(
                f"MITM started: 0.0.0.0:{listen_port} -> {target_host}:{target_port} "
                f"mode={mode} rate={rate}"
            )
        except Exception as ex:
            self.logmsg(f"MITM start failed: {ex}")

    def stop_mitm(self):
        if self.mitm is not None:
            self.mitm.stop()
            self.mitm = None
            self.logmsg("MITM stopped")

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def on_close(self):
        self.stop_mic()
        self.stop_sender()
        self.stop_receiver()
        self.stop_mitm()
        self.root.destroy()


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
