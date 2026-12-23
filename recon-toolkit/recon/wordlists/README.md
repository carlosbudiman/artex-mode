Drop DNS brute-force wordlists (`*.txt`) and `resolvers.txt` here. `install.sh` downloads
SecLists top-20k and the trickest resolvers list. Point `config.json` `wordlist` / `resolvers`
at other files to override. The pipeline picks the first `*.txt` here if `wordlist` is unset.
