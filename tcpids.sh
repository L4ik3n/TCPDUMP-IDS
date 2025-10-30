#!/bin/bash

if [[ "$EUID" -ne 0 ]] ; then
	echo "This script must be run as root"
	exit
fi


IPS_LOGFILE="./ips.log"
DOMAIN_LOGFILE="./domain.log"
PORT_LOGFILE="./port.log"


SUS_IPS_FILE=''
SUS_DOMAINS_FILE=''
SUS_PORTS_FILE=''
ALLOWED_PORTS_FILE=''
INTERFACE=''
IF_SET=0
IP_SET=0
D_SET=0
P_SET=0
A_SET=0


HELP_MESSAGE="OPTIONS:

	Required (At least one of this must be provided):
		-i <file> 	File containing suspicious IP adresses.
		-d <file>	File containing suspicious domain names.
		-f <file>	File containing suspicious(filtered) port numbers.
		-a <file>	File containing allowed port numbers.
				(You cannot use both -f and -a)
	Required:
		-I <interface>	Network interface to monitor."
				
		
# -I interface 
# -d filtered domains file
# -i filtered ips file
# -f filtered ports file
# -a allowed ports


while getopts ":I:i:d:f:a:" opt; do
	case $opt in
		I)
			INTERFACE="${OPTARG}"
			IF_SET=1
			;;
		i)
			SUS_IPS_FILE="${OPTARG}"
			IP_SET=1
			;;
		d)
			SUS_DOMAINS_FILE="${OPTARG}"
			D_SET=1
			;;
		f)
			SUS_PORTS_FILE="${OPTARG}"
			P_SET=1
			;;
		a)
			ALLOWED_PORTS_FILE="${OPTARG}"
			A_SET=1
			;;
		\?)
			echo "Invalid option -${OPTARG}"
			echo "${HELP_MESSAGE}"
			exit 1
			;;
		:)
			echo "No argument specified"
			echo "${HELP_MESSAGE}"
			;;
	esac
done

if [ "${IF_SET}" -eq 0 ]; then
	echo "${HELP_MESSAGE}"
	exit
fi


if [[ "${IP_SET}" -eq 1 || "${D_SET}" -eq 1 || "${P_SET}" -eq 1 || "${A_SET}" -eq 1 ]]; then
	if [[ "${P_SET}" -eq 1 && "${A_SET}" -eq 1 ]]; then
		echo "${HELP_MESSAGE}"
		exit
	fi
else 
	echo "${HELP_MESSAGE}"
	exit
fi



echo "d(-_-)b Listening for..."


sniff_for_ips() {
	echo "[+] IPs"
	local sus_ips=$(awk 'NF > 0' "${SUS_IPS_FILE}"| paste -s | awk '{gsub("\t", " or host "); print $0}')
	tcpdump -nni "${INTERFACE}" -l "host ${sus_ips}"| while read -r log; do
	local entry="[IP FOUND  $(date +"%Y-%m-%d %H:%M:%S")] ${log}"
	echo "${entry}" >> "${IPS_LOGFILE}"
done

}


sniff_for_domains() {
	echo "[+] domains"
	
	tcpdump -nni "${INTERFACE}" -l 'port 53' | grep -Fi -f "${SUS_DOMAINS_FILE}" --line-buffered | while read -r log; do 
		local entry="[DOMAIN FOUND  $(date +"%Y-%m-%d %H:%M:%S")] ${log}" 
		echo "${entry}" >> "${DOMAIN_LOGFILE}"
	done
}


sniff_for_ports() {
	echo "[+] ports"
	if [ "${P_SET}" -eq 1 ]; then
		local sus_ports=$(awk 'NF > 0' "${SUS_PORTS_FILE}"| paste -s | awk '{gsub("\t", " or port "); print $0}')
		tcpdump -nni "${INTERFACE}" -l "port ${sus_ports}" | while read -r log; do
			local entry="[PORT FOUND  $(date +"%Y-%m-%d %H:%M:%S")] ${log}"
			echo "${entry}" >> "${PORT_LOGFILE}"
		done
	else
		local allow_ports=$(cat "${ALLOWED_PORTS_FILE}" | paste -s | awk  '{gsub("\t", " and not port "); print $0}')

		tcpdump -nni "${INTERFACE}" -l "not port ${allow_ports}" | while read -r log; do
			local entry="[PORT FOUND  $(date +"%Y-%m-%d %H:%M:%S")] ${log}"
			echo "${entry}" >> "${PORT_LOGFILE}"
		done
	fi
		
}

if [ "${IP_SET}" -eq 1 ]; then
	sniff_for_ips &
fi
if [ "${D_SET}" -eq 1 ]; then
	sniff_for_domains &
fi
if [[ "${P_SET}" -eq 1 || "${A_SET}" -eq 1 ]]; then
	sniff_for_ports &
fi

wait
