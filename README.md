# Suggestions for new features to make the app more usable and improve its quality.
- Create a sandbox without virtualization (consume as **little memory** as possible)
and run commands inside it to isolate from the real file system.
- If the first feature is possible, add an argument --allow-write (-aw) /path/ that allow
to modify directly the physical file followed by the path variable (the path may be 
a directory, a file and a pattern).
- Finally add a feature likes sql transaction commit that accept all changes from 
the sandbox to the current actual files. Require a confirmation prompt and user's password before commit.
Use flag --auto-commit (-ac) or run commit in our created shell to active this feature.