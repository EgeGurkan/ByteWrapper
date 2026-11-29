# Byte Wrapper

**Turn files, scripts, and installers into convenient Windows `.exe` packages.**

Byte Wrapper is a lightweight, easy-to-use Windows application for creating self-extracting executable packages. Whether you're sharing a script, distributing a collection of files, or preparing a simple installer, Byte Wrapper brings the packaging options together in one interface.

<img width="380" alt="Byte Wrapper application interface" src="https://github.com/user-attachments/assets/20295340-4d55-4746-95d1-328ced08fd08" />

## Features

- **Package files or folders** into a single `.exe` file.
- **Automatic execution:** choose a file to run after extraction, or use **Extract Only** to unpack files without launching anything.
- **Flexible extraction:** select where the contents should be extracted, including Windows locations such as `%Temp%`.
- **Optional compression and protection:** reduce package size, enable encryption, or set a password.
- **Custom appearance:** choose an icon, filename, description, and version for your package.
- **Execution options:** request administrator privileges, hide the initial command window, show a progress bar, or manage cleanup after execution.
- **Shortcut creation:** add shortcuts to the Desktop, Start Menu, or a custom location.
- **Reusable settings:** export and import configurations as JSON files.
- **Drag-and-drop support:** quickly select source files, folders, and icons.

Byte Wrapper can also display supported configuration or embedded source information from compatible EXE/SFX packages by dropping them onto the application's top-left icon. This does **not** reveal the source code of arbitrary Windows programs.

## Getting Started

### Option 1: Download the application

1. Visit the [Releases page](https://github.com/EgeGurkan/ByteWrapper/releases).
2. Download the available **Byte Wrapper** executable.
3. Run it on Windows.

### Option 2: Run from Python source

You'll need **Windows**, **Python 3.10 or newer**, and the required Python packages.

1. Download or clone this repository.
2. Open a terminal in the project folder and install the dependencies:

   ```bash
   py -m pip install PyQt6 Pillow pillow-jxl-plugin
   ```

3. Start Byte Wrapper:

   ```bash
   py "Byte Wrapper.py"
   ```

### Additional requirement for creating packages

Byte Wrapper uses **7-Zip** and the **Windows .NET Framework C# compiler (`csc.exe`)** when building executable packages. Install [7-Zip](https://www.7-zip.org/) if it is not already available. The application looks for supported 7-Zip tools in common installation locations and beside the application.

If a build cannot start, check that these tools are available on your Windows system.

## How to Use

1. **Source Folder:** choose or drag in the file or folder you want to package.
2. **Extract To:** choose the destination where the package should unpack its contents.
3. **Run File:** select the file to launch after extraction. Leave execution disabled by choosing **Extract Only** if you only want to unpack files.
4. **Output:** choose where the finished `.exe` should be saved.
5. **Customize:** set the name, icon, description, version, and any shortcut details you need.
6. **Choose options:** enable compression, password protection, or other preferences as needed.
7. Click **Start Process** to create your package.

Use **Export** to save your settings for later, and **Import** to load them again.

> **Note:** Only package and distribute files you own or have permission to share. Some options, such as administrator access or automatic execution, may trigger normal Windows security prompts. Test your finished package before distributing it.

## Build the App Yourself (Optional)

If you want to create a standalone version of the Byte Wrapper application, install PyInstaller:

```bash
py -m pip install pyinstaller
```

Then, from the repository folder, run:

```bash
py -m PyInstaller --noconfirm --clean --onefile --windowed --name "Byte Wrapper" --icon "Byte.ICO" --collect-all pillow_jxl "Byte Wrapper.py"
```

The generated application will be in the `dist` folder.

## Feedback and Contributions

Found a bug or have an idea for an improvement? Feel free to [open an issue](https://github.com/EgeGurkan/ByteWrapper/issues) or submit a pull request.

## Responsible Use

Byte Wrapper is a general-purpose packaging tool intended for legitimate purposes such as distributing your own scripts, files and installers.

- Only package and distribute files that you own or are licensed to redistribute, and comply with the licenses of any third-party software you include.
- **Do not** use Byte Wrapper to create, disguise or distribute malware, to bypass security software, or to run software on computers without the owner's informed consent. Such use is strictly prohibited and is the sole responsibility of the person who does it.
- Self-extracting executables may be flagged by antivirus software (false positives). Always test your packages and inform recipients what a package does before they run it.

## Disclaimer

- Byte Wrapper is an independent, non-commercial hobby project. It is **not affiliated with, endorsed by or sponsored by Microsoft Corporation, Igor Pavlov / 7-Zip** or any other third party. "Windows", ".NET" and "7-Zip" are trademarks of their respective owners and are used only to describe compatibility. 7-Zip and the .NET Framework are **not** included in this repository; they are used only if already installed on your system and remain subject to their own licenses.
- The software is provided **"as is", without warranty of any kind**, express or implied. To the maximum extent permitted by law, the author is not liable for any damages, data loss, security incidents or other liability arising from the use of this software or of any package created with it. The person who creates and distributes a package is solely responsible for its contents and its effects.

## License

Released under the [MIT License](LICENSE) © 2026 ByteWrapper Contributors.
