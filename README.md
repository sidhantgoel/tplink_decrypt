# tplink_decrypt

This project implements a tplink firmware decryption utility ported from GPL
sources provided by TP Link.

## Building the Project

To build the project, you need to have CMake installed. Follow these steps:

1. Open a terminal and navigate to the project directory:
   ```
   cd /path/to/tplink_decrypt
   ```

2. Create a build directory:
   ```
   mkdir build
   cd build
   ```

3. Run CMake to configure the project:
   ```
   cmake ..
   ```

4. Build the project:
   ```
   make
   ```

## Running the Decryption Program

After building the project, you can run the decryption program using the following command:

```
./decrypt <input_file> <output_file>
```

- `<input_file>`: The path to the encrypted file that you want to decrypt.
- `<output_file>`: The path where the decrypted file will be saved.

## Example

```
./decrypt encrypted_file.bin decrypted_file.txt
```

This command will decrypt `encrypted_file.bin` and save the result in `decrypted_file.txt`.

## Dependencies

Make sure to link against the necessary libraries for AES encryption and decryption. This project may require OpenSSL or a similar library for AES functionality.