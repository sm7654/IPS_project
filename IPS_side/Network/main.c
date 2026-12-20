#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <time.h>
#include <string.h>



#define PROMISCUOUS 0x00000001
#define MAX_FILES 5
#define PATH "/tmp/"
#define intervals 10
char errbuf[PCAP_ERRBUF_SIZE];



void packethandler(u_char *dumpFile, const struct pcap_pkthdr *header, const u_char *pkt_data);
int SelectInterFace(int interfacesCount);
void printInterfaces(pcap_if_t* i, int* cnt);
void addPrefixToFilename(char** file_name, char* argument_name);
char* concat(const char *s1, const char *s2);


int main()
{
    char* Fname = "packets.pcap";
    pcap_if_t* interfaces = NULL;
    int interfacesCount = 0;


    char* file_name = (char *)malloc(sizeof(char)*strlen(Fname) + 2 + 1);
    addPrefixToFilename(&file_name, Fname);


    printf("\n====================================================================\n");
    printf("                     NETWORK PACKET SNIFFER                         \n");
    printf("====================================================================\n\n");

    // find and print all interfaces
    //------------------------------------------------------------------------
    printf("[*] Scanning for available network interfaces...\n");
    printf("--------------------------------------------------------------------\n");
    if (pcap_findalldevs(&interfaces, errbuf) == -1)
    {
        fprintf(stderr, "[!] Error: %s\n", errbuf);
        return 1;
    }
    printInterfaces(interfaces, &interfacesCount);
    printf("--------------------------------------------------------------------\n");
    //------------------------------------------------------------------------



    //user interaction to select interface
    //------------------------------------------------------------------------
    int selectedInterface_index = SelectInterFace(interfacesCount);
    while (selectedInterface_index--) {
        interfaces = interfaces->next;
    }
    pcap_if_t* SelectedInterface = interfaces;
    //------------------------------------------------------------------------




    //connecting to an interface
    //------------------------------------------------------------------------
    printf("\n====================================================================\n");
    printf("[*] Connecting to Interface:\n");
    printf("    Name        : %s\n", SelectedInterface->description);
    printf("    Device ID   : %s\n", SelectedInterface->name);
    printf("--------------------------------------------------------------------\n");
    pcap_t* SnifferModule= pcap_open_live(SelectedInterface->name, 65536, PCAP_OPENFLAG_PROMISCUOUS, 5000, errbuf);
    if (SnifferModule == NULL) {
        printf("[!] Connection Failed: %s\n", errbuf);
        return 1;
    } else {
        printf("[+] Status: Connected successfully!\n");
    }
    printf("====================================================================\n\n");
    //------------------------------------------------------------------------


    printf("[*] Starting Packet Capture (%d intervals, 5s each)...\n", intervals);
    printf("--------------------------------------------------------------------\n");
    for (unsigned short i=0; i< intervals; i++) {
        *file_name = '0' + i;
        printf("\n[Interval %2d/%d] Target Path : %s\n", i + 1, intervals, concat(PATH, file_name));
        pcap_dumper_t* dump_file = pcap_dump_open(SnifferModule, concat(PATH, file_name));
        if (dump_file == NULL) {
            printf("                Status      : [!] Error opening file\n");
            return -1;
        }

        printf("                Capturing   : Sniffing traffic for 5 seconds...\n");
        //ensures that sniffer works
        time_t start_time = time(NULL);
        while (difftime(time(NULL), start_time) < 5.0) {
            pcap_dispatch(SnifferModule, -1, packethandler, (u_char*)dump_file);
        }
        pcap_dump_close(dump_file);
        printf("                Status      : [+] File '%s' saved.\n", file_name);
    }

    printf("\n====================================================================\n");
    printf("[+] Capture Complete! Cleaning up resources and exiting.\n");
    printf("====================================================================\n");

    pcap_freealldevs(interfaces);
    pcap_close(SnifferModule);
    free(file_name);

    return 0;
}









void packethandler(u_char* dumpFile, const struct pcap_pkthdr* header, const u_char* pkt_data) {
    pcap_dump(dumpFile, header, pkt_data);
}

int SelectInterFace(int interfacesCount) {
    int temp = 0;
    printf("\n[?] Please select an interface index to sniff: ");
    scanf("%d", &temp);

    while (temp < 0 || temp > interfacesCount) {
        printf("[!] Invalid selection. Enter a number between 0 and %d.\n", interfacesCount);
        printf("[?] Please select an interface index to sniff: ");
        scanf("%d", &temp);
    }
    return temp;
}
void printInterfaces(pcap_if_t* i, int* cnt) {
    if (i == NULL)
        printf("[!] No interfaces found!\n");
    while (i) {
        printf("  [%d] %s\n", (*cnt)++, i->description ? : i->name);
        i = i->next;
    }
}
void addPrefixToFilename(char** file_name, char* argument_name) {
    (*file_name)[strlen(argument_name) + 2] = '\0';
    memcpy(*file_name + 2, argument_name, strlen(argument_name));
    char prefix_file_name[] = "X_";
    memcpy(*file_name, prefix_file_name, 2);
}
char* concat(const char *s1, const char *s2) {
    size_t len = strlen(s1) + strlen(s2) + 1;
    char *res = malloc(len);
    if (res) {
        snprintf(res, len, "%s%s", s1, s2);
    }
    return res;
}
