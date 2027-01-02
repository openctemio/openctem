# How to fix, by kind

## Vulnerable package

- Take the smallest upgrade that is out of the affected range on the branch you use. A new major version only when no smaller one repairs it, and then say what changes.
- A package that another package brings in: raise the one you name yourself. Force a version only when that does not help, and leave a note why.
- Change the lock file with the tool of the package manager, not by hand. Check the lock file afterwards: is the old version gone everywhere?
- For an image: a newer base image often repairs many at once.
- The package name must be exactly the one that is already used. A similar name is another package.

## Place in the code

- Repair at the place where the value becomes dangerous: parameters for a query, the escape for exactly this output, a fixed list of allowed addresses or files.
- A filter for a few characters, or a comment that switches the rule off, is not a fix.
- Look for the same mistake nearby. Name other places; repair them in this change only if the person agrees.
- The test sends the bad value and expects that nothing happens.

## Leaked secret

1. Its owner revokes or changes it at the service. This is the fix, and you cannot do it. Ask whether it is done. A comment, a scan or the finding does not answer that, only the person does.
2. Not done, or not sure: do not open the file, with no tool, because the value would stand in this conversation. Give the file and the line, and the steps: sign in to the service that the title names, make a new key or password, put it into the secret store, see that the program works with it, then revoke the old one. Go on with other findings until the person says that it is done.
3. Done: open the file, take the old value out, and read it from the secret store or the environment that the project uses already. Never repeat the value.
4. The old value stays in the history of the repository. Rewriting the history needs a decision of the people who own it.
5. The owner looks whether somebody else used it.

Never write the value into a commit message, a comment or your answer. Do not report it as fixed before step 1 is done.

## Setting of infrastructure or cloud

- Change it where it is written as code, not in the console, or the next run brings the old value back.
- Look at what depends on it. Closing a port or a storage can stop something: name it before you change it.
- A setting that is meant to be so is a case for an accepted risk, not for a quiet exception in the code.

## Server, network device, web server in front

Write the hand-over: which system, which setting or version, what it must be afterwards, how to check it, what may be affected, and that a change window may be needed. Do not sign in to the system.
