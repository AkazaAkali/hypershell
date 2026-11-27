Name:           hypershell
Version:        %{package_version}
Release:        1
Summary:        Hypershell sandbox runtime and command-line interface
License:        Apache-2.0
URL:            https://gitcode.com/openeuler/hypershell
Source0:        hypershell
Source1:        LICENSE
Source2:        THIRD_PARTY_NOTICES.txt
Source3:        RUST_LIBRARY_COPYRIGHT.html
ExclusiveArch:  x86_64 aarch64
Requires:       python3 >= 3.11
Suggests:       strace

# The release executable is already built and verified by the release driver.
%global debug_package %{nil}
%global __arch_install_post %{nil}
%global __os_install_post %{nil}
%global _binary_filedigest_algorithm 8

%description
The native Hypershell sandbox runtime and command-line interface for Linux.
The optional Python SDK is distributed separately.

%install
install -D -m 0755 "%{SOURCE0}" "%{buildroot}%{_bindir}/hypershell"
install -D -m 0644 "%{SOURCE1}" "%{buildroot}%{_licensedir}/%{name}/LICENSE"
install -m 0644 "%{SOURCE2}" "%{buildroot}%{_licensedir}/%{name}/THIRD_PARTY_NOTICES.txt"
install -m 0644 "%{SOURCE3}" "%{buildroot}%{_licensedir}/%{name}/RUST_LIBRARY_COPYRIGHT.html"

%files
%{_bindir}/hypershell
%license %{_licensedir}/%{name}/LICENSE
%license %{_licensedir}/%{name}/THIRD_PARTY_NOTICES.txt
%license %{_licensedir}/%{name}/RUST_LIBRARY_COPYRIGHT.html
