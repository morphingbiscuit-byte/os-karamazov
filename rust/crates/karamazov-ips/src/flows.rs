//! The table of open connections: fixed size, the one used least recently makes room.

use crate::packet::Endpoint;
use std::collections::HashMap;

/// Client first, as the kernel's connection table sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub client: Endpoint,
    pub server: Endpoint,
}

const NONE: usize = usize::MAX;

struct Slot<T> {
    key: Key,
    value: T,
    seen: u64,
    /// Bytes this entry holds outside of the table.
    held: usize,
    newer: usize,
    older: usize,
}

pub struct Flows<T> {
    index: HashMap<Key, usize>,
    slots: Vec<Option<Slot<T>>>,
    free: Vec<usize>,
    newest: usize,
    oldest: usize,
    capacity: usize,
    pub held: usize,
}

impl<T> Flows<T> {
    pub fn new(capacity: usize) -> Flows<T> {
        Flows {
            index: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            newest: NONE,
            oldest: NONE,
            capacity,
            held: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    fn slot(&mut self, at: usize) -> Option<&mut Slot<T>> {
        self.slots.get_mut(at)?.as_mut()
    }

    fn unlink(&mut self, at: usize) {
        let Some((newer, older)) = self.slot(at).map(|s| (s.newer, s.older)) else {
            return;
        };
        match self.slot(newer) {
            Some(s) => s.older = older,
            None => self.newest = older,
        }
        match self.slot(older) {
            Some(s) => s.newer = newer,
            None => self.oldest = newer,
        }
    }

    fn link(&mut self, at: usize) {
        let before = self.newest;
        if let Some(s) = self.slot(at) {
            s.newer = NONE;
            s.older = before;
        }
        match self.slot(before) {
            Some(s) => s.newer = at,
            None => self.oldest = at,
        }
        self.newest = at;
    }

    /// The entry, now the newest one.
    pub fn get(&mut self, key: &Key, now: u64) -> Option<&mut T> {
        let at = *self.index.get(key)?;
        self.unlink(at);
        self.link(at);
        let s = self.slot(at)?;
        s.seen = now;
        Some(&mut s.value)
    }

    pub fn insert(&mut self, key: Key, value: T, now: u64) {
        self.remove(&key);
        while self.index.len() >= self.capacity.max(1) {
            self.remove_oldest();
        }
        let slot = Some(Slot {
            key,
            value,
            seen: now,
            held: 0,
            newer: NONE,
            older: NONE,
        });
        let at = match self.free.pop() {
            Some(at) => {
                self.slots[at] = slot;
                at
            }
            None => {
                self.slots.push(slot);
                self.slots.len() - 1
            }
        };
        self.index.insert(key, at);
        self.link(at);
    }

    pub fn remove(&mut self, key: &Key) {
        if let Some(at) = self.index.remove(key) {
            self.unlink(at);
            if let Some(s) = self.slots[at].take() {
                self.held -= s.held;
            }
            self.free.push(at);
        }
    }

    pub fn remove_oldest(&mut self) -> bool {
        let Some(key) = self.slot(self.oldest).map(|s| s.key) else {
            return false;
        };
        self.remove(&key);
        true
    }

    /// Makes room for contents and returns how many entries went. Those that hold most go first, so that many full
    /// ones cannot push out a small one. It goes down to 7/8 of the limit, so that not every packet looks at all entries.
    pub fn make_room(&mut self, limit: usize) -> u64 {
        if self.held <= limit {
            return 0;
        }
        let mut full: Vec<(usize, Key)> = self
            .slots
            .iter()
            .flatten()
            .filter(|s| s.held > 0)
            .map(|s| (s.held, s.key))
            .collect();
        full.sort_unstable_by_key(|(held, _)| std::cmp::Reverse(*held));
        let mut gone = 0;
        for (_, key) in full {
            if self.held <= limit / 8 * 7 {
                break;
            }
            self.remove(&key);
            gone += 1;
        }
        gone
    }

    /// Notes how much memory an entry holds now.
    pub fn account(&mut self, key: &Key, held: usize) {
        if let Some(&at) = self.index.get(key) {
            let before = self.slot(at).map_or(0, |s| std::mem::replace(&mut s.held, held));
            self.held = self.held + held - before;
        }
    }

    pub fn remove_unused(&mut self, now: u64, longer_than: u64) {
        while self
            .slot(self.oldest)
            .is_some_and(|s| now.saturating_sub(s.seen) > longer_than)
        {
            self.remove_oldest();
        }
    }
}
