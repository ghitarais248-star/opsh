#!/usr/bin/env python3
"""
opsh - Mini-Shell en Python 3 (Module Systèmes d'Exploitation)
Auteur : Ghita Rais
Fonctionnalités : commandes internes (builtins), alias, redirections (<, >, >>),
pipes (->), création de processus (fork/execvp/waitpid) et gestion des signaux.
"""

import os
import sys
import shlex
import signal
import platform

# Dictionnaire des alias personnalisés vers les commandes Linux standard
ALIASES = {
    "list": "ls",
    "show": "cat",
    "copy": "cp",
    "move": "mv",
    "del": "rm",
    "newdir": "mkdir",
    "newfile": "touch",
}

# Historique des commandes saisies durant la session
HISTORIQUE = []


def afficher_aide():
    """Affiche l'aide des commandes intégrées et des alias d'opsh."""
    print("=== opsh - Aide ===")
    print("Commandes internes (builtins) :")
    print("  osinfo            : Affiche les informations du système")
    print("  path              : Affiche le répertoire courant")
    print("  go <dossier>      : Change de répertoire (cd)")
    print("  say <texte>       : Affiche un message (echo)")
    print("  past              : Affiche l'historique des commandes")
    print("  info              : Affiche cette aide")
    print("  quit              : Quitte opsh")
    print("\nAlias disponibles :")
    for alias, cmd in ALIASES.items():
        print(f"  {alias:<10} -> {cmd}")
    print("\nOpérateurs supportés : < (entrée), > (sortie), >> (ajout), -> (pipe)")


def executer_builtin(tokens):
    """
    Exécute une commande interne (builtin) dans le processus parent ou enfant.
    Retourne True si la commande était un builtin, False sinon.
    """
    cmd = tokens[0]

    if cmd == "osinfo":
        print(f"Système : {platform.system()} {platform.release()} ({platform.machine()})")
        print(f"Utilisateur : {os.getenv('USER', 'inconnu')}")
        return True

    if cmd == "path":
        print(os.getcwd())
        return True

    if cmd == "go":
        cible = tokens[1] if len(tokens) > 1 else os.path.expanduser("~")
        try:
            os.chdir(cible)
        except OSError as e:
            print(f"opsh: go: {e.strerror}", file=sys.stderr)
        return True

    if cmd == "say":
        print(" ".join(tokens[1:]))
        return True

    if cmd == "past":
        for i, ligne in enumerate(HISTORIQUE, start=1):
            print(f"{i:3d}  {ligne}")
        return True

    if cmd == "info":
        afficher_aide()
        return True

    return False


def extraire_redirections(tokens):
    """
    Sépare les tokens de la commande des redirections (<, >, >>).
    Retourne (args, fichier_entree, fichier_sortie, mode_append).
    """
    args = []
    fichier_entree = None
    fichier_sortie = None
    mode_append = False

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "<" and i + 1 < len(tokens):
            fichier_entree = tokens[i + 1]
            i += 2
        elif tok == ">" and i + 1 < len(tokens):
            fichier_sortie = tokens[i + 1]
            mode_append = False
            i += 2
        elif tok == ">>" and i + 1 < len(tokens):
            fichier_sortie = tokens[i + 1]
            mode_append = True
            i += 2
        else:
            args.append(tok)
            i += 1

    return args, fichier_entree, fichier_sortie, mode_append


def appliquer_redirections(fichier_entree, fichier_sortie, mode_append):
    """Applique les redirections d'entrée/sortie via os.open() et os.dup2()."""
    if fichier_entree:
        fd_in = os.open(fichier_entree, os.O_RDONLY)
        os.dup2(fd_in, sys.stdin.fileno())
        os.close(fd_in)

    if fichier_sortie:
        flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if mode_append else os.O_TRUNC)
        fd_out = os.open(fichier_sortie, flags, 0o644)
        os.dup2(fd_out, sys.stdout.fileno())
        os.close(fd_out)


def executer_pipeline(etapes):
    """
    Exécute une ou plusieurs commandes reliées par '->' (pipes)
    en utilisant os.pipe(), os.fork(), os.dup2() et os.execvp().
    """
    nb_etapes = len(etapes)
    pids = []
    fd_precedent = None

    for idx, etape in enumerate(etapes):
        try:
            tokens = shlex.split(etape)
        except ValueError as e:
            print(f"opsh: erreur de syntaxe : {e}", file=sys.stderr)
            return

        if not tokens:
            continue

        # Remplacement des alias personnalisés
        if tokens[0] in ALIASES:
            tokens[0] = ALIASES[tokens[0]]

        args, f_in, f_out, append = extraire_redirections(tokens)
        if not args:
            continue

        # Cas simple : commande interne sans pipe ni redirection
        if nb_etapes == 1 and not f_in and not f_out and args[0] in {
            "osinfo", "path", "go", "say", "past", "info"
        }:
            executer_builtin(args)
            return

        # Création d'un pipe si ce n'est pas la dernière étape
        if idx < nb_etapes - 1:
            r_fd, w_fd = os.pipe()
        else:
            r_fd, w_fd = None, None

        pid = os.fork()
        if pid == 0:
            # Processus enfant : restaurer le comportement par défaut de Ctrl+C
            signal.signal(signal.SIGINT, signal.SIG_DFL)

            try:
                if fd_precedent is not None:
                    os.dup2(fd_precedent, sys.stdin.fileno())
                    os.close(fd_precedent)

                if w_fd is not None:
                    os.dup2(w_fd, sys.stdout.fileno())
                    os.close(w_fd)
                if r_fd is not None:
                    os.close(r_fd)

                appliquer_redirections(f_in, f_out, append)

                if executer_builtin(args):
                    sys.stdout.flush()
                    os._exit(0)

                os.execvp(args[0], args)
            except FileNotFoundError:
                print(f"opsh: commande introuvable : {args[0]}", file=sys.stderr)
                os._exit(127)
            except OSError as e:
                print(f"opsh: {args[0]} : {e.strerror}", file=sys.stderr)
                os._exit(1)
        else:
            # Processus parent : fermer les descripteurs inutilisés
            pids.append(pid)
            if fd_precedent is not None:
                os.close(fd_precedent)
            if w_fd is not None:
                os.close(w_fd)
            fd_precedent = r_fd

    # Attente de la fin de tous les processus enfants du pipeline
    for pid in pids:
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass


def main():
    """Boucle principale interactive (REPL) du mini-shell opsh."""
    # Le shell parent ignore Ctrl+C (SIGINT) pour ne pas se fermer brutalement
    signal.signal(signal.SIGINT, signal.SIG_IGN)

    while True:
        try:
            ligne = input("opsh> ").strip()
        except EOFError:
            # Gestion propre de Ctrl+D
            print()
            break
        except KeyboardInterrupt:
            print()
            continue

        if not ligne:
            continue

        HISTORIQUE.append(ligne)

        if ligne == "quit":
            break

        # Découpage par pipe personnalisé '->'
        etapes = [segment.strip() for segment in ligne.split("->")]
        executer_pipeline(etapes)


if __name__ == "__main__":
    main()
