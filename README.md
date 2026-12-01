# opsh — Mini-Shell en Python

Mini-shell développé en Python 3 sous Linux (WSL2) dans le cadre du module **Systèmes d'Exploitation** par **Ghita Rais**.

## Exécution

cd ~/opsh/code
python3 opsh.py

## Fonctionnalités
- **Builtins** : `osinfo`, `path`, `go`, `say`, `past`, `info`, `quit`
- **Alias** : `list`, `show`, `copy`, `move`, `del`, `newdir`, `newfile`
- **Redirections et pipes** : `<`, `>`, `>>`, `->`
- **Processus et signaux** : `fork`, `execvp`, `waitpid`, `SIGINT` (`Ctrl+C`), `EOF` (`Ctrl+D`)
