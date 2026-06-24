#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#define MAX_PORT 65535
struct listener {
	char banner[1024];
	int port;
};
struct listener socketDef() {

// Choose between a preconfigured server or a manually configured one
//
// This label allows you to jump back here from the other menus
setup:
	int config;
	puts("Welcome. How would you like to set up your Honeypot?\n\n");
	puts("1. Standard Configuration\n2. Custom Configuration\n");

// To loop until a correct option is entered
input:
	struct listener listener;
	int option;
	printf("  -> ");
	scanf("%d", &config);
	switch (config) {
		case 0:
			exit(0);
		case 1:
			puts("Service:\n\n");
			puts(" 1. HTTP\n\\
 2. HTTPS\n\\
 3. SSH\n\\
 4. MSSQL\n\\
 5. FTP\n");

//choose the port for a preconfigured server
//for reassignment use:
//snprintf(response, sizeof(response)"new banner");
port:
			printf("  -> ");
			scanf("%d", &option);
			switch (option) {
				case 0:
					goto setup;
				case 1:
					const char *response = "HTTP/1.1 200 OK\r\n"
        "Date: Sun, 01 Mar 2026 20:00:00 GMT\r\n"
        "Server: Apache/2.4.58 (Ubuntu)\r\n"
        "Last-Modified: Wed, 15 Jan 2026 12:00:00 GMT\r\n"
        "Content-Length: 45\r\n"
        "Content-Type: text/html\r\n"
        "Connection: close\r\n"
        "\r\n"
        "<html><body><h1>Access Denied!</h1><script>alert('Make Better Choices')</script></body></html>";
					listener.port = 80;
					strcpy(listener.banner, response);
					return listener;
				case 2:
					listener.port = 443;
					strcpy(listener.banner, "Secure Web Server\n");
					return listener;
				case 3:
					listener.port = 22;
					strcpy(listener.banner, "SSH Server\n");
					return listener;
				case 4:
					listener.port = 1433;
					strcpy(listener.banner, "Database Server\n");
					return listener;
				case 5:
					listener.port = 20;
					strcpy(listener.banner, "FTP Server\n");
					return listener;
				default:
					puts("\x1b[31m Please enter a valid option.\x1b[0m");
					goto port;
				}
		case 2:

//enter configuration for a custom server
customPort:		
			listener.port = 1;
			char banner[1024];
			printf("Port:\n  -> ");
			scanf("%d", &listener.port);
			if (listener.port < 5 || listener.port > MAX_PORT){
				printf("%d", listener.port);
				puts("\x1b[31m Valid ports are only from \x1b[32m5-65,535.\x1b[0m");
				goto customPort;
			}
			printf("Service Banner:\n  -> ");
			scanf("%s", &banner);
			strncpy(listener.banner, banner, 1024);
			return listener;
		default:
			puts("x1b[31m Please enter a valid option.\x1b[0m");
			goto input;
		}
}

int main (void) {
	//gets the time for logging purposes
	time_t unixTime;
	time(&unixTime);

	int server_fd, connection;
	struct sockaddr_in server_addr;
	struct sockaddr_in client_addr;
	struct listener notice = socketDef();
	int addrLen = sizeof(client_addr);
	long valread;

	//socket creation
	if((server_fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
		perror("Socket Creation failed");
		exit(EXIT_FAILURE);
	}
	server_addr.sin_family = AF_INET;
	server_addr.sin_addr.s_addr = INADDR_ANY;
	server_addr.sin_port = htons(notice.port);
	memset(server_addr.sin_zero, '\0', sizeof(server_addr.sin_zero));
	//socket binding + error handling
	if(bind(server_fd, (struct sockaddr *)&server_addr, 
		sizeof(server_addr)) < 0) {
		perror("Bind failed");
		exit(EXIT_FAILURE);
	}

	//listen + error handling
	if(listen(server_fd, 10) < 0) {
		perror("Listen failed");
		exit(EXIT_FAILURE);
	}
	puts("Socket Created \x1b[32mSuccessfully!\x1b[0m");
	printf("Honeypot started on port %d. %s\n", notice.port, asctime(localtime(&unixTime)));
	FILE *log = fopen("HoneypotLog.log", "a");
	fprintf(log, "Honeypot started on port %d. %s\n", notice.port, asctime(localtime(&unixTime)));
	fclose(log);

	//Listener for intrusion attempts
	while (1) {
		//incoming connection accepted
		if(connection = accept(server_fd, (struct sockaddr*)&client_addr, (socklen_t*)&addrLen) < 0) {
		perror("Accept failed");
		exit(EXIT_FAILURE);
		}
		//needed to print the notification (frees up the buffer)
		int flags = fcntl(connection, F_GETFL, 0);
		fcntl(connection, F_SETFL, flags | O_NONBLOCK);

		//response
		write(connection, notice.banner, strlen(notice.banner));

		//notification in the terminal about a connection
		char buffer[30000] = {0};
		char attacker[INET_ADDRSTRLEN];
		valread = read(connection, buffer, (sizeof(buffer) - 1));
		
		puts("\n***Intrusion Attempt Detected!***\n");
		log = fopen("HoneypotLog.log", "a");
		fprintf(log, "\n***Intrusion Attempt Detected***\n");
		//puts the client ip address into a readable format
		inet_ntop(AF_INET, &client_addr, attacker, INET_ADDRSTRLEN);
		//time of the connection
		time(&unixTime);

		printf("src: %s %s\n%s\n", attacker, asctime(localtime(&unixTime)), buffer);
		fprintf(log, "%s [Critical] %s\n%s\n", asctime(localtime(&unixTime)), attacker, buffer);
		printf("===============================\n");
		//close the socket
		shutdown(connection, SHUT_RDWR);
		fclose(log);
		close(connection);
	}
	return 0;
}
