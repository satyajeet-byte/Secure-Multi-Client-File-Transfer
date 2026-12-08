# Command names
LOGIN = "LOGIN"
LIST = "LIST"
MSG = "MSG"
BROADCAST = "BROADCAST"
UPLOAD = "UPLOAD"
DOWNLOAD = "DOWNLOAD"
SEND = "SEND"
LOGOUT = "LOGOUT"


# Security-related commands
REGISTER_KEY = "REGISTER_KEY"
GET_PUBLIC_KEY = "GET_PUBLIC_KEY"


# Successful responses
LOGIN_OK = "LOGIN_OK"
READY = "READY"
OK = "OK"


# Error responses
ERROR = "ERROR"
INVALID_LOGIN = "INVALID_LOGIN"
USERNAME_TAKEN = "USERNAME_TAKEN"
NOT_LOGGED_IN = "NOT_LOGGED_IN"
INVALID_COMMAND = "INVALID_COMMAND"
FILE_NOT_FOUND = "FILE_NOT_FOUND"
USER_NOT_FOUND = "USER_NOT_FOUND"
INVALID_KEY = "INVALID_KEY"
INTEGRITY_ERROR = "INTEGRITY_ERROR"


# Message separator and framing
SEPARATOR = "|"
MESSAGE_END = "\n"


# File transfer
FILE_CHUNK_SIZE = 4096

# Per-socket buffers for incoming control messages
_socket_buffers = {}

# Create a protocol message.
def create_message(command, *args):
    fields = [str(command), *(str(arg) for arg in args)]
    if any(any(char in field for char in (SEPARATOR, "\r", "\n")) for field in fields):
        raise ValueError("Protocol fields cannot contain pipes or line breaks.")
    return SEPARATOR.join(fields) + MESSAGE_END


# Parse a protocol message.
def parse_message(message):
    message = message.rstrip("\r\n")
    parts = message.split(SEPARATOR)
    command = parts[0]
    arguments = parts[1:]
    return command, arguments


# Receive one complete text message.
# Uses a per-socket buffer so bytes received after the newline are preserved for the next message.
def receive_message(sock):
    if sock not in _socket_buffers: _socket_buffers[sock] = bytearray()
    buffer = _socket_buffers[sock]

    while True:
        newline_index = buffer.find(b"\n")

        if newline_index != -1:
            message = bytes(buffer[:newline_index])
            del buffer[:newline_index + 1]
            return message.decode("utf-8")

        chunk = sock.recv(4096)

        if not chunk:
            _socket_buffers.pop(sock, None)
            return None

        buffer.extend(chunk)
        if len(buffer) > 1024 * 1024 and b"\n" not in buffer:
            raise ValueError("Protocol message exceeds 1 MiB.")

# Remove buffered data when a connection closes.
def clear_socket_buffer(sock):
    _socket_buffers.pop(sock, None)

FILES = "FILES"


def receive_chunk(sock, size):
    buffer = _socket_buffers.get(sock)
    if buffer:
        chunk = bytes(buffer[:size])
        del buffer[:len(chunk)]
        return chunk
    return sock.recv(size)


def has_buffered_message(sock):
    return b"\n" in _socket_buffers.get(sock, b"")
