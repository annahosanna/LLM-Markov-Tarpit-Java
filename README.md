# An LLM Markov Tarpit

### Who cares?

- This was directly inspired by Nepethes (Markov) and Anubis (PoW), and can be used to make LLM bots less efficient.
- Nepethes alone produces the Markov text, but parrallel scans can increase cpu load. The goal is that the output potentially increases the content in the context window of the bot, and that the bot never finishes its task.
- Anubis has the concept of Proof Of Work, wherein the browser has to solve a problem to continue. A user would probably not notice the very brief delay of some background javascript solving a math problem; however, for a large number of bots it is a waste of their cpu time. Furthermore the complexity of the problem can be increased, which taxes the bots even more.

### The Math

- What is a Markov Chain
  - Statelessly produce a statistically accurate next item, based on previous item(s).
  - This uses a second order markov chain, meaning that two samples predict the third.
  - In this case a block of text is read to seed a `<Key,<StringArray>>`
    - Key is the prior two words
    - Every time those two words are seen, the third is appened to the array.
    - A random selection over the length of the array produces
      - A third word that is in the correct context of the two former words
      - Appears at a realistic statistical rate
