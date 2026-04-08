** ETW Core parking tool

For this project I want you to write a tool for tracking when the cpu cores are parked by the windows Kernel

- You should implement it as a vs2022 sln/project, using C++
- You should use ETW
- You probably use  "Microsoft-Windows-Kernel-Processor-Power"
	- I need you to figure out the details.
- You need to track the 
	- park state of each logical core
	- when it last changed state
	- if the core is an efficiency core or performance core



- for output, I want you to use WriteConsoleOutputA, to generate a fullsize console application, writing every character once every 500ms
	- see https://github.com/jonasmr/demote_tracker/blob/main/demote_tracker.cpp for inspiration
- You should print a line for each core
	- Color the main number based on if its an efficiency core
	- write 'ACTIVE' or 'PARKED' depending on whether it is parked
	- Write how many seconds its been in this state.
	
