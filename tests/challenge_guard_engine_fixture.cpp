#include <sys/socket.h>

#include <cstddef>

extern "C" ssize_t engine_sendto(int fd, const void* data, std::size_t length) {
    return sendto(fd, data, length, 0, nullptr, 0);
}

extern "C" ssize_t engine_send(int fd, const void* data, std::size_t length) {
    return send(fd, data, length, 0);
}

extern "C" ssize_t engine_sendmsg(int fd, const void* data, std::size_t length) {
    iovec part{const_cast<void*>(data), length};
    msghdr message{};
    message.msg_iov = &part;
    message.msg_iovlen = 1;
    return sendmsg(fd, &message, 0);
}
