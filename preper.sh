#! /bin/bash
# Programming and idea by : Iman Homayouni
# GitLab : http://gitlab.homayouni.info/
# Email : iman@homayouni.info
# Last update : Thu, 18 Dec 2025 14:14:07
# libpcap-traffic-mirroring v2
# ------------------------------------------------------------------------------------------------------------------------------------- #


# change directory to temp
cd /tmp/

# download check-root-privilege project
git -c http.sslVerify=false clone https://gitlab.homayouni.info/homayouni/check-root-privilege -b main

# run check-root-privilege script
bash /tmp/check-root-privilege/check-root-privilege.sh &> /dev/null
[ "$?" != "0" ] && echo 'Permission denied. use root user' && exit 1

# download find-os-version project
git -c http.sslVerify=false clone https://gitlab.homayouni.info/homayouni/find-os-version -b main

# run find-os-version script
bash /tmp/find-os-version/find-os-version.sh | grep -i 'jammy\|noble' &> /dev/null
[ "$?" != "0" ] && echo 'Only jammy|noble distribution [Linux Ubuntu 22.04|24.04] supported' && exit 1

# update packages
apt-get update

# install some packages
apt-get install build-essential libpcap-dev -y

# clean up terminal
clear

# print msg on terminal
echo -e "[>] ------------------------------------------------------------------------ [<]"
echo -e "[>] Change MTU for mirror interface :"
echo -e "[>]   ip link set ens34 mtu 9000"
echo -e "[>]"
echo -e "[>] Compile project using :"
echo -e "[>]   gcc libpcap-traffic-mirroring.c -lpcap -o libpcap-traffic-mirroring"
echo -e "[>] ------------------------------------------------------------------------ [<]"
