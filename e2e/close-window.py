"""Ask the visible window called DeadBolt to close, the way its close button
does. Exits with 3 if there is no X11 display to do that on."""

import ctypes
import sys
from ctypes import POINTER, Structure, byref, c_char_p, c_int, c_long, c_uint, c_ulong, c_void_p


class ClientMessage(Structure):
    _fields_ = [("type", c_int), ("serial", c_ulong), ("send_event", c_int), ("display", c_void_p), ("window", c_ulong),
                ("message_type", c_ulong), ("format", c_int), ("data", c_long * 5), ("pad", c_long * 24)]


try:
    x = ctypes.CDLL("libX11.so.6")
except OSError:
    sys.exit(3)
x.XOpenDisplay.restype = c_void_p
x.XDefaultRootWindow.restype = x.XInternAtom.restype = c_ulong
x.XDefaultRootWindow.argtypes = [c_void_p]
x.XInternAtom.argtypes = [c_void_p, c_char_p, c_int]
x.XQueryTree.argtypes = [c_void_p, c_ulong, POINTER(c_ulong), POINTER(c_ulong), POINTER(POINTER(c_ulong)), POINTER(c_uint)]
x.XFetchName.argtypes = [c_void_p, c_ulong, POINTER(c_char_p)]
x.XGetWindowAttributes.argtypes = [c_void_p, c_ulong, c_void_p]
x.XSendEvent.argtypes = [c_void_p, c_ulong, c_int, c_long, c_void_p]
x.XCloseDisplay.argtypes = [c_void_p]

# Windows of other programs can go away while they are looked at, which by
# default ends this program. The calls then return nothing instead.
on_error = ctypes.CFUNCTYPE(c_int, c_void_p, c_void_p)(lambda display, event: 0)
x.XSetErrorHandler(on_error)

display = x.XOpenDisplay(None)
if not display:
    sys.exit(3)


def windows(parent):
    root, up, children, count = c_ulong(), c_ulong(), POINTER(c_ulong)(), c_uint()
    if x.XQueryTree(display, parent, byref(root), byref(up), byref(children), byref(count)):
        for child in children[: count.value]:
            yield child
            yield from windows(child)


def is_visible(window):
    # XWindowAttributes: five ints, two pointers and so on; map_state is the
    # int at byte 92 on 64-bit computers.
    attributes = ctypes.create_string_buffer(256)
    x.XGetWindowAttributes(display, window, attributes)
    return c_int.from_buffer(attributes, 92).value == 2


for window in windows(x.XDefaultRootWindow(display)):
    name = c_char_p()
    if x.XFetchName(display, window, byref(name)) and name.value == b"DeadBolt" and is_visible(window):
        event = ClientMessage(type=33, window=window, format=32, message_type=x.XInternAtom(display, b"WM_PROTOCOLS", 0))
        event.data[0] = x.XInternAtom(display, b"WM_DELETE_WINDOW", 0)
        x.XSendEvent(display, window, 0, 0, byref(event))
        x.XCloseDisplay(display)
        sys.exit(0)
sys.exit("no visible DeadBolt window")
