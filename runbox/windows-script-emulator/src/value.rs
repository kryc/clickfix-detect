use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, Weak};

pub type ArrayRef = Arc<Mutex<Vec<Value>>>;
pub type ObjectRef = Arc<Mutex<BTreeMap<String, Value>>>;

#[derive(Clone, Debug)]
pub(crate) struct ComRef {
    pub id: usize,
    lifetime: Arc<()>,
}

impl ComRef {
    pub fn new(id: usize) -> Self {
        Self {
            id,
            lifetime: Arc::new(()),
        }
    }

    pub fn downgrade(&self) -> Weak<()> {
        Arc::downgrade(&self.lifetime)
    }
}

impl PartialEq for ComRef {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

#[derive(Debug, Clone)]
enum WeakNode {
    Array(Weak<Mutex<Vec<Value>>>),
    Object(Weak<Mutex<BTreeMap<String, Value>>>),
}

#[derive(Debug, Default)]
pub(crate) struct Heap {
    nodes: Mutex<Vec<WeakNode>>,
}

impl Heap {
    #[cfg(test)]
    pub fn live_nodes(&self) -> usize {
        self.nodes
            .lock()
            .unwrap()
            .iter()
            .filter(|node| match node {
                WeakNode::Array(value) => value.strong_count() > 0,
                WeakNode::Object(value) => value.strong_count() > 0,
            })
            .count()
    }

    pub fn array(&self, values: Vec<Value>) -> Value {
        let value = Arc::new(Mutex::new(values));
        self.nodes
            .lock()
            .unwrap()
            .push(WeakNode::Array(Arc::downgrade(&value)));
        Value::Array(value)
    }

    pub fn object(&self, values: BTreeMap<String, Value>) -> Value {
        let value = Arc::new(Mutex::new(values));
        self.nodes
            .lock()
            .unwrap()
            .push(WeakNode::Object(Arc::downgrade(&value)));
        Value::Object(value)
    }

    pub fn collect<'a>(&self, roots: impl Iterator<Item = &'a Value>) -> HashSet<usize> {
        let mut pending = roots.cloned().collect::<Vec<_>>();
        let mut reachable = HashSet::new();
        let mut com_objects = HashSet::new();
        while let Some(value) = pending.pop() {
            match value {
                Value::Array(values) if reachable.insert(Arc::as_ptr(&values) as usize) => {
                    pending.extend(values.lock().unwrap().iter().cloned());
                }
                Value::Object(values) if reachable.insert(Arc::as_ptr(&values) as usize) => {
                    pending.extend(values.lock().unwrap().values().cloned());
                }
                Value::Com(id) => {
                    com_objects.insert(id.id);
                }
                _ => {}
            }
        }
        let mut nodes = self.nodes.lock().unwrap();
        nodes.retain(|node| match node {
            WeakNode::Array(weak) => {
                if let Some(values) = weak.upgrade() {
                    if !reachable.contains(&(Arc::as_ptr(&values) as usize)) {
                        values.lock().unwrap().clear();
                    }
                    true
                } else {
                    false
                }
            }
            WeakNode::Object(weak) => {
                if let Some(values) = weak.upgrade() {
                    if !reachable.contains(&(Arc::as_ptr(&values) as usize)) {
                        values.lock().unwrap().clear();
                    }
                    true
                } else {
                    false
                }
            }
        });
        com_objects
    }

    pub fn clone_roots(&self, roots: &BTreeMap<String, Value>) -> (Self, BTreeMap<String, Value>) {
        let heap = Self::default();
        let nodes = self.nodes.lock().unwrap();
        let mut copies = HashMap::new();
        for node in nodes.iter() {
            match node {
                WeakNode::Array(weak) => {
                    if let Some(value) = weak.upgrade() {
                        copies.insert(Arc::as_ptr(&value) as usize, heap.array(Vec::new()));
                    }
                }
                WeakNode::Object(weak) => {
                    if let Some(value) = weak.upgrade() {
                        copies.insert(Arc::as_ptr(&value) as usize, heap.object(BTreeMap::new()));
                    }
                }
            }
        }
        let copy = |value: &Value| match value {
            Value::Array(values) => copies[&(Arc::as_ptr(values) as usize)].clone(),
            Value::Object(values) => copies[&(Arc::as_ptr(values) as usize)].clone(),
            _ => value.clone(),
        };
        for node in nodes.iter() {
            match node {
                WeakNode::Array(weak) => {
                    if let Some(old) = weak.upgrade() {
                        if let Value::Array(new) = &copies[&(Arc::as_ptr(&old) as usize)] {
                            *new.lock().unwrap() = old.lock().unwrap().iter().map(&copy).collect();
                        }
                    }
                }
                WeakNode::Object(weak) => {
                    if let Some(old) = weak.upgrade() {
                        if let Value::Object(new) = &copies[&(Arc::as_ptr(&old) as usize)] {
                            *new.lock().unwrap() = old
                                .lock()
                                .unwrap()
                                .iter()
                                .map(|(key, value)| (key.clone(), copy(value)))
                                .collect();
                        }
                    }
                }
            }
        }
        let roots = roots
            .iter()
            .map(|(key, value)| (key.clone(), copy(value)))
            .collect();
        (heap, roots)
    }
}

impl Drop for Heap {
    fn drop(&mut self) {
        self.collect(std::iter::empty());
    }
}

/// A script value. Arrays and objects are shared references, so aliases observe
/// each other's mutations as in JScript.
#[derive(Clone, Default)]
pub enum Value {
    #[default]
    Undefined,
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(ArrayRef),
    Object(ObjectRef),
    Com(ComRef),
}

impl Value {
    /// Returns a snapshot of array elements, or `None` for non-arrays.
    #[must_use]
    pub fn array_items(&self) -> Option<Vec<Value>> {
        match self {
            Self::Array(values) => Some(values.lock().unwrap().clone()),
            _ => None,
        }
    }

    #[must_use]
    pub fn truthy(&self) -> bool {
        match self {
            Self::Undefined | Self::Null => false,
            Self::Bool(value) => *value,
            Self::Number(value) => *value != 0.0 && !value.is_nan(),
            Self::String(value) => !value.is_empty(),
            Self::Array(_) | Self::Object(_) | Self::Com(_) => true,
        }
    }

    #[must_use]
    pub fn number(&self) -> f64 {
        self.number_guarded(&mut Vec::new())
    }

    fn number_guarded(&self, active: &mut Vec<*const ()>) -> f64 {
        match self {
            Self::Undefined => f64::NAN,
            Self::Null => 0.0,
            Self::Bool(value) => f64::from(*value),
            Self::Number(value) => *value,
            Self::String(value) => value.trim().parse().unwrap_or(f64::NAN),
            Self::Array(values) => {
                let pointer = Arc::as_ptr(values).cast::<()>();
                let single = {
                    let values = values.lock().unwrap();
                    (values.len() == 1).then(|| values[0].clone())
                };
                match single {
                    _ if active.contains(&pointer) => 0.0,
                    Some(value) => {
                        active.push(pointer);
                        let number = value.number_guarded(active);
                        active.pop();
                        number
                    }
                    None => f64::NAN,
                }
            }
            Self::Object(_) | Self::Com(_) => f64::NAN,
        }
    }

    #[must_use]
    pub fn string(&self) -> String {
        self.string_guarded(&mut Vec::new())
    }

    /// Joins array elements with `separator`, rendering cyclic references as empty
    /// strings like JScript.
    #[must_use]
    pub fn join(values: &ArrayRef, separator: &str) -> String {
        Self::join_guarded(values, separator, &mut Vec::new())
    }

    fn join_guarded(values: &ArrayRef, separator: &str, active: &mut Vec<*const ()>) -> String {
        let pointer = Arc::as_ptr(values).cast::<()>();
        if active.contains(&pointer) {
            return String::new();
        }
        active.push(pointer);
        let items = values.lock().unwrap().clone();
        let output = items
            .iter()
            .map(|value| value.string_guarded(active))
            .collect::<Vec<_>>()
            .join(separator);
        active.pop();
        output
    }

    fn string_guarded(&self, active: &mut Vec<*const ()>) -> String {
        match self {
            Self::Undefined => "undefined".into(),
            Self::Null => "null".into(),
            Self::Bool(value) => value.to_string(),
            Self::Number(value) if value.fract() == 0.0 => format!("{value:.0}"),
            Self::Number(value) => value.to_string(),
            Self::String(value) => value.clone(),
            Self::Array(values) => Self::join_guarded(values, ",", active),
            Self::Object(_) => "[object Object]".into(),
            Self::Com(_) => "[object ActiveXObject]".into(),
        }
    }
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Undefined, Self::Undefined) | (Self::Null, Self::Null) => true,
            (Self::Bool(left), Self::Bool(right)) => left == right,
            (Self::Number(left), Self::Number(right)) => left == right,
            (Self::String(left), Self::String(right)) => left == right,
            (Self::Array(left), Self::Array(right)) => Arc::ptr_eq(left, right),
            (Self::Object(left), Self::Object(right)) => Arc::ptr_eq(left, right),
            (Self::Com(left), Self::Com(right)) => left == right,
            _ => false,
        }
    }
}

impl fmt::Debug for Value {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Undefined => formatter.write_str("Undefined"),
            Self::Null => formatter.write_str("Null"),
            Self::Bool(value) => formatter.debug_tuple("Bool").field(value).finish(),
            Self::Number(value) => formatter.debug_tuple("Number").field(value).finish(),
            Self::String(value) => formatter.debug_tuple("String").field(value).finish(),
            Self::Array(values) => write!(formatter, "Array(len={})", values.lock().unwrap().len()),
            Self::Object(entries) => {
                write!(formatter, "Object(len={})", entries.lock().unwrap().len())
            }
            Self::Com(id) => formatter.debug_tuple("Com").field(id).finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreachable_cycles_are_collected_and_heap_drop_clears_remaining_cycles() {
        let heap = Heap::default();
        let Value::Array(array) = heap.array(Vec::new()) else {
            unreachable!()
        };
        let Value::Object(object) = heap.object(BTreeMap::new()) else {
            unreachable!()
        };
        let array_weak = Arc::downgrade(&array);
        let object_weak = Arc::downgrade(&object);
        array.lock().unwrap().push(Value::Object(object.clone()));
        object
            .lock()
            .unwrap()
            .insert("array".into(), Value::Array(array.clone()));
        drop(array);
        drop(object);
        heap.collect(std::iter::empty());
        assert!(array_weak.upgrade().is_none());
        assert!(object_weak.upgrade().is_none());

        let Value::Array(array) = heap.array(Vec::new()) else {
            unreachable!()
        };
        let weak = Arc::downgrade(&array);
        array.lock().unwrap().push(Value::Array(array.clone()));
        drop(array);
        drop(heap);
        assert!(weak.upgrade().is_none());
    }
}
