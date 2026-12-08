# File Selection – an Autopsy add-on

In the past, I didn't use Autopsy because I had difficulty navigating the file system of forensic images, so I never took the time to explore the rich features it offers.

I designed File Selection to make it easy to examine the folder and file structure within a forensic image. It lets you view, check and sort files across folders and all their subfolders. Checked files can then be tagged or exported to a CSV file.

These features are essential to my typical investigations, and they give me the comfort level to use Autopsy as a primary tool and explore what else it has to offer.

This is my first module. It has been helpful to me, and I hope it is helpful to others.

I designed File Selection and tested the module with forensic images. The code was written with the help of Claude, an AI assistant from Anthropic.

## Requirements
Autopsy 4.23.1 on Windows.

## Module Location
FileSelection-1.10.nbm in this folder.

## Source Code
https://github.com/KevinJoon/FileSelection.nbm

## Install
In Autopsy: **Tools > Plugins > Downloaded > Add Plugins...**, choose `FileSelection-1.10.nbm`, then **Install**.

To check your download, run this in PowerShell and compare the result with `FileSelection-1.10.nbm.sha256.txt`:

    Get-FileHash .\FileSelection-1.10.nbm -Algorithm SHA256

## Use
Open a case, then use **Tools > Select Files...**, or right-click a folder and choose **Select Files in This Folder...**.

## License
Apache License 2.0, the same license as Autopsy. See `LICENSE.txt`.

## Contact
Kevin Cohen – kcohen@datatriage.com. Bug reports and suggestions are welcome through GitHub Issues.
