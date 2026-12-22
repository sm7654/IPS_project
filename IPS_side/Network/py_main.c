#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <time.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>



#define PROMISCUOUS 0x00000001
#define SNIFF_TIME 5
#define intervals 10
char errbuf[PCAP_ERRBUF_SIZE];
pcap_if_t* SelectedInterface;
pcap_t* SnifferModule = NULL;
char* prefixedFileName;
char* folderPath;

void breakLoop(int signal);
void configure(char* _folderPath, char* baseFileName, int intervals, int maxSniffTime);
void selectInterfaces(int interfacesCount);
void openPcapLive();
void startCapturing(int fileIndex);
void packethandler(u_char *dumpFile, const struct pcap_pkthdr *header, const u_char *pkt_data);
int SelectInterFace(int interfacesCount);
void printInterfaces(pcap_if_t* i, int* cnt);
void addPrefixToFilename(char** file_name, char* argument_name);
char* concat(const char *s1, const char *s2);


void breakLoop(int signal) {

    if (SnifferModule != NULL)
        pcap_breakloop(SnifferModule);

}

void freeAllResources() {
    pcap_freealldevs(interfaces);
    pcap_close(SnifferModule);
    free(prefixedFileName);
    free(folderPath);
}
void configure(char* _folderPath, char* baseFileName, int intervals, int maxSniffTime) {
    
    char* prefixedFileName = (char *)malloc(sizeof(char)*strlen(baseFileName) + 2 + 1);
    addPrefixToFilename(&prefixedFileName, baseFileName);
    folderPath = (char *)malloc(sizeof(char)*strlen(_folderPath));



    struct sigaction sa = {0};
    sa.sa_handler = breakLoop;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGALRM, &sa, NULL);
}

void selectInterfaces(int interfacesCount) {
        //------------------------------------------------------------------------
    int selectedInterface_index = SelectInterFace(interfacesCount);
    while (selectedInterface_index--) {
        interfaces = interfaces->next;
    }
    SelectedInterface = interfaces;
    //------------------------------------------------------------------------

}
void scanInterfaces() {
    
    printf("\n====================================================================\n");
    printf("                     NETWORK PACKET SNIFFER                         \n");
    printf("====================================================================\n\n");

    pcap_if_t* interfaces = NULL;
    int interfacesCount = 0;
    printf("[*] Scanning for available network interfaces...\n");
    printf("--------------------------------------------------------------------\n");
    if (pcap_findalldevs(&interfaces, errbuf) == -1)
    {
        fprintf(stderr, "[!] Error: %s\n", errbuf);
        return 1;
    }
    printInterfaces(interfaces, &interfacesCount);
    selectInterfaces(interfacesCount);
    printf("--------------------------------------------------------------------\n");
}


void openPcapLive() {
    //------------------------------------------------------------------------
    printf("\n====================================================================\n");
    printf("[*] Connecting to Interface:\n");
    printf("    Name        : %s\n", SelectedInterface->description);
    printf("    Device ID   : %s\n", SelectedInterface->name);
    printf("--------------------------------------------------------------------\n");
    SnifferModule= pcap_open_live(SelectedInterface->name, 65536, PROMISCUOUS, 5000, errbuf);
    if (SnifferModule == NULL) {
        printf("[!] Connection Failed: %s\n", errbuf);
        return 1;
    } else {
        printf("[+] Status: Connected successfully!\n");
    }
    printf("====================================================================\n\n");
    //------------------------------------------------------------------------

}



void startCapturing(int fileIndex) {
    printf("[*] Starting Packet Capture (%d intervals, 5s each)...\n", intervals);
    printf("--------------------------------------------------------------------\n");
    
    *prefixedFileName = '0' + fileIndex;
    char* fullFilePath = concat(folderPath, prefixedFileName);
    printf("\n[Interval %2d/%d] Target Path : %s\n", i + 1, intervals, fullFilePath);
    pcap_dumper_t* dump_file = pcap_dump_open(SnifferModule, fullFilePath);
    if (dump_file == NULL) {
        printf("                Status      : [!] Error opening file\n");
        return -1;
    }

    //ensures that sniffer works
    time_t start_time = time(NULL);
    alarm(SNIFF_TIME);
    int ret = pcap_loop(SnifferModule, -1, packethandler, (u_char*)dump_file);
    pcap_dump_close(dump_file);
    printf("                Status      : [+] File '%s' saved.\n", prefixedFileName);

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
