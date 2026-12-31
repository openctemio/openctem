# Design principles

What we want the console to feel like, and why. The
[style contract](../ui-style-contract.md) says how to build it: sizes, components,
states. When the contract has no answer, decide from this page. When a rule there
works against a principle here, change the rule.

**The goal.** A person who knows little about technology opens the console, sees
what concerns them and does it, without a manual, and likes using it. Security
experts lose nothing: the depth is one step away.

Some work needs security knowledge, such as judging whether a finding is real. There
the page explains in plain words what is going on, and how to hand it to someone who can.

## The principles

### 1. The answer comes first

The first screen says in one sentence how things stand and what to do next: "3 need
you today", not only four figures. A figure without a meaning is noise.

_Ask: can a newcomer say after five seconds what this page tells them?_

### 2. One screen, one job

One main button, one row of tabs, the full width for the main content. Details open
over the page when asked for. We never squeeze a second thing in beside the first.

Full width means both edges. The section, card or dialog owns them, and what stands in
it starts and ends there: a field, a table. Room on a wide screen is used by columns
(the heading beside its fields, two fields in halves), never by an empty strip at the
end, a yard-long field, larger text or extra cards.

The width is there to be used. A figure stands next to its label, and figures that
belong together stand side by side, never one per row with the number at the far
edge. A list takes the whole width of its section. Choices that need a line of
explanation stand in a grid.

_Ask: what can go one step away without anybody missing it? Is one side of the
section empty while the other is squeezed? Do all fields end at one edge?_

### 3. What stays the same stays still

Title, tabs, main button and search row keep their exact place from one page to its
neighbour. What differs starts below them. We do not reserve blank space, and we do
not hide a jump behind an animation. Loading, empty, error and late news follow the
same rule.

_Ask: switch between two neighbours. Does anything they share move, even by a pixel?_

### 4. Sizes step down evenly

Few text sizes, one step at a time from the page title to the smallest label. Nothing
on a normal page is larger than its title, figures included. Weight and place give
emphasis, not a sudden big line. What people read is larger than what they scan in a table.

_Ask: does any line jump out that is not the most important one?_

### 5. Plain words, few words

We write what a colleague would say. An exact term that is needed stands beside its
plain meaning. Short does not mean unexplained: cut repetition and decoration, keep
the sentence that helps somebody decide.

_Ask: would somebody outside the security team understand the label?_

### 6. Say what we know, and what we do not

"Not scanned yet" is not "no problems". A failure never looks like an empty list, an
unknown value never looks like zero, and a possible path is called possible. What an
AI wrote or did is marked as such.

_Ask: could this page make somebody feel safe without a reason?_

### 7. Power behind simple defaults

The safe default works without a choice. Advanced options are folded away, never
removed. The system does the work itself when the evidence is clear, and it offers a
list where it can, while typing by hand stays possible.

_Ask: how many decisions does the common case need? Can one go?_

### 8. Safe to try

Before a change to many things the page says how many it touches. What can be undone
offers Undo. An error says how to fix it. Nothing typed is ever lost. A second
check of identity comes only where the risk is real.

Escape, a click outside and the X ask first, and only when something was typed; Cancel is a decision and closes at once. The exception is an editor of a whole layout or a list of steps (the dashboard editor, the workflow form): there Cancel asks when something was changed, because one click would drop a long piece of work.

_Ask: what happens to a person who clicks the wrong thing here?_

### 9. The same thing looks the same everywhere

One pattern, one shared component, one word for one thing. A fault found on one page
is fixed in the shared part and looked for on every other page.

Things also have one place. Pages in the menu are for work. Whatever decides how
something behaves, or who may do it, is in Settings.

_Ask: does this exist already? If it is nearly right, improve it for everybody._

### 10. Calm, not decorated

One accent colour, used where to act. No coloured stripes on cards, no gradients, no
ornament, no separators made of dots. A frame, a colour or an icon has to carry a
meaning (the frames and the light that do are listed in
[visual style](visual-style.md)). Pleasure comes from things that work without friction and from seeing
progress.

_Ask: remove it. Does the page say less? If not, leave it out._

### 11. As good on a phone and for everybody

The phone page is designed, not shrunk. Everything works with a keyboard, a screen
reader and enlarged text, in every language of the console.

_Ask: has somebody looked at it at 390 px, at 200% text and without a mouse?_

## How we decide

1. **Walk the task** as the person it is for, from the first page to the end, before
   drawing a page.
2. **Look for evidence:** recognized standards, studies, products people like. Take
   the idea, keep our own colours and character. A measured result beats taste.
3. **Show pictures**, before and after, with realistic data and the ugly cases: long
   names, no data, an error, one row, thousands of rows.
4. **Turn a decision into a check** where a machine can see it, so that it holds when
   nobody remembers the reason.
5. **Write it down:** the reason here, the rule in the style contract, in the same
   pull request as the change.

A principle may lose against another one on a page. Say so in the pull request, with
the reason.
