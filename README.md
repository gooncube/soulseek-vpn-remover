# soulseek-vpn-remover
A Nicotine+ extension to ping the Netify.ai website and various similar IP lookup websites to test if any of a detected IP is connected to a VPN or to a Tor connection, and to use pattern-based profiling of chat messages to identify with decent confidence if a user is a troll-bot.

Vibecoded, but not vibelogiced, the actual functions, like when the plugin does what and how, were all devised fully by a human, such as figuring out which websites to pull, and which parts of the HTML to read to fetch the correct data, and the specific patterns used to identify bots, were all devised by me, a human, with no help from AI, Claude did nothing except create the code to my specification, I did all the testing and devised the do-what-when-and-how

if you do not trust whether the plugin is safe, remember: it is FOSS and GPLv3, so feel free to look at or change the code!



heres a little help with that:

the __init__.py file is a pre-runtime check for the runtime.py being intact and matching the latest version, including checking for and handling updates

the runtime.py is the primary code that handles all the constant IP lookups and various other checks

the runtimehash.sha256 file is a SHA256 hash of the runtime.py file, intended to verify the integrity of the runtime.py when you update

the PLUGININFO file is a plaintext file that tells nicotine+ information about the plugin such as the name, description, version, and authors


# Installation
    In Nicotine+ settings, select the "Plugins" menu, then press "Add Plugins"

    In the opened directory, create a folder named "soulseek_vpn_remover"

    Copy "PLUGININFO" and "__init__.py" to the folder

    When you open Nicotine+ and activate the plugin, it should give a popup prompting you to update/install it,
    if it does not, simply run the command /vprepair to manually prompt it to update/install

# Functionalities:
    When it detects an IP address, it will grab the IP and first check it against log files, if it is logged then it will use the log to decide an action, if it is not logged then it will ping the HTML web page of Netify.ai with the specific IP to check, and apply a simple check for keywords. The keywords are chosen to be ones that appear on pages that are connected to a Tor circuit or to a VPN, and not ones connected to a residential IP
    
    It will ignore users on your buddy list, and will not check their IP

    It prints all of its taken actions to a log file in the home directory and to the debug window

    the command /vpurge can be typed in any chat box to pull a recent list of IP addresses associated with VPNs from https://github.com/Joe12387/open-source-vpn-ip-lists to create a local pre-made list of offending IPs, it can also update the list as Joe12387 updates the lists on the repo

    the command /vpclear will remove all stored offending and non-offending IP addresses, resetting the plugin to a base state





It is not untested, i have tested that its functions all work, and I have it on my server gxdedsrv.
# Yes, it is made with Claude, specifically Sonnet 5.5 Medium, using these prompts for the initial 1.0 version:

1: make me a plugin for the soulseek client nicotine+ where whenever the plugin sees an ip, as in lets say someone joins a chatroom im in, or someone sends a search request to my client, or someone sends a message to me, basically every single IP my client can get access to, and it looks it up online by grabbing the webpage https://www.netify.ai/resources/ips/ suffixed by the IP, for instance https://www.netify.ai/resources/ips/198.44.136.252, and the plugin lets me put keywords in the code, not in plugin settings but in the code, where if they appear at all in the text in that web page when it pulls it then the plugin instantly IP bans, IP ignores, account bans, and account ignores that IP and user and all users attached to that IP, and then also adds that IP and all accounts it sees associated with it to a log file in my home directory

2: does it echo in debug whether it failed or succeeded to grab the netify.ai page? and then also echo in debug when it takes action against an account?

3: make it ignore users that are on my buddy list, and make it send a dm to someone if it has taken action against them and they try to download from me, that message saying they are banned for use of a vpn
(including paste with the code with an added full list of VPN services copied by-hand from Netify.ai)

4: make it so that whenever someone sends a message in a chatroom it will check, and if they join a chatroom it will check, and if i get a search request it will check, but first it always checks the ip against a local log to see if it is flagged as safe or violating before, if it is already flagged then it doesnt check again, so it doesnt check known-safe and known-dangerous IPs multiple times
