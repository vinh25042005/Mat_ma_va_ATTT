
import os


class LSBSteganography:

    def __init__(self):
        self.header_size = 54                            

    def _read_bmp(self, filepath):
        with open(filepath, 'rb') as f:
            data = f.read()


        if data[:2] != b'BM':
            raise ValueError("Not a valid BMP file")


        data_offset = int.from_bytes(data[10:14], 'little')

        header = data[:data_offset]
        pixels = bytearray(data[data_offset:])

        return header, pixels

    def _write_bmp(self, filepath, header, pixels):
        with open(filepath, 'wb') as f:
            f.write(header)
            f.write(bytes(pixels))

    def calculate_capacity(self, image_path):
        header, pixels = self._read_bmp(image_path)


        return (len(pixels) // 8) - 4

    def hide(self, image_path, message, output_path):
        if isinstance(message, str):
            message = message.encode('utf-8')

        header, pixels = self._read_bmp(image_path)


        max_size = (len(pixels) // 8) - 4
        if len(message) > max_size:
            raise ValueError(f"Message too large: {len(message)} > {max_size} bytes")


        msg_len = len(message).to_bytes(4, 'big')
        data_to_hide = msg_len + message


        bits = []
        for byte in data_to_hide:
            for i in range(7, -1, -1):
                bits.append((byte >> i) & 1)


        for i, bit in enumerate(bits):

            pixels[i] = (pixels[i] & 0xFE) | bit


        self._write_bmp(output_path, header, pixels)

        return len(message)

    def extract(self, image_path):
        header, pixels = self._read_bmp(image_path)


        length_bits = []
        for i in range(32):
            length_bits.append(pixels[i] & 1)


        msg_len = 0
        for bit in length_bits:
            msg_len = (msg_len << 1) | bit


        max_possible = (len(pixels) // 8) - 4
        if msg_len > max_possible or msg_len < 0:
            raise ValueError("Invalid or corrupted message length")


        message_bits = []
        for i in range(32, 32 + msg_len * 8):
            message_bits.append(pixels[i] & 1)


        message = bytearray()
        for i in range(0, len(message_bits), 8):
            byte = 0
            for bit in message_bits[i:i+8]:
                byte = (byte << 1) | bit
            message.append(byte)

        return bytes(message)


def create_test_bmp(filepath, width=100, height=100):

    header = bytearray(54)


    header[0:2] = b'BM'


    row_size = (width * 3 + 3) & ~3
    data_size = row_size * height
    file_size = 54 + data_size


    header[2:6] = file_size.to_bytes(4, 'little')


    header[10:14] = (54).to_bytes(4, 'little')


    header[14:18] = (40).to_bytes(4, 'little')


    header[18:22] = width.to_bytes(4, 'little')
    header[22:26] = height.to_bytes(4, 'little')


    header[26:28] = (1).to_bytes(2, 'little')


    header[28:30] = (24).to_bytes(2, 'little')


    header[34:38] = data_size.to_bytes(4, 'little')


    pixels = bytearray()
    for y in range(height):
        for x in range(width):

            b = (x * 255 // width) % 256
            g = (y * 255 // height) % 256
            r = ((x + y) * 128 // (width + height)) % 256
            pixels.extend([b, g, r])


        padding = row_size - width * 3
        pixels.extend([0] * padding)


    with open(filepath, 'wb') as f:
        f.write(header)
        f.write(pixels)

    return filepath
