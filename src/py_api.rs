use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

use crate::core::{self, AstAttrValue, AstNode, PluginConfig, RenderConfig};

fn ast_node_to_py(py: Python<'_>, node: &AstNode) -> PyResult<Py<PyAny>> {
    let dict = PyDict::new(py);
    dict.set_item("type", &node.kind)?;
    if let Some(ref raw) = node.raw {
        dict.set_item("raw", raw)?;
    }
    if !node.attrs.is_empty() {
        let attrs = PyDict::new(py);
        for (k, v) in &node.attrs {
            match v {
                AstAttrValue::Str(s) => attrs.set_item(k, s)?,
                AstAttrValue::Int(i) => attrs.set_item(k, *i)?,
                AstAttrValue::Bool(b) => attrs.set_item(k, *b)?,
            }
        }
        dict.set_item("attrs", attrs)?;
    }
    if !node.children.is_empty() {
        let children = PyList::empty(py);
        for ch in &node.children {
            children.append(ast_node_to_py(py, ch)?)?;
        }
        dict.set_item("children", children)?;
    }
    Ok(dict.into_any().unbind())
}

#[pyclass(frozen, name = "MarkdownEngine", module = "mistune_rs._core")]
pub struct PyMarkdownEngine {
    cfg: RenderConfig,
}

#[pymethods]
impl PyMarkdownEngine {
    #[new]
    #[pyo3(signature = (escape=true, hard_wrap=false, plugins=None))]
    fn new(escape: bool, hard_wrap: bool, plugins: Option<Vec<String>>) -> PyResult<Self> {
        let plugin_cfg = match plugins {
            Some(names) => PluginConfig::from_names(&names).map_err(PyValueError::new_err)?,
            None => PluginConfig::default(),
        };
        Ok(Self {
            cfg: RenderConfig {
                escape,
                hard_wrap,
                plugins: plugin_cfg,
            },
        })
    }

    fn render_html(&self, py: Python<'_>, text: String) -> String {
        let cfg = &self.cfg;
        py.detach(|| core::render_html(&text, cfg))
    }

    fn render_ast(&self, py: Python<'_>, text: String) -> PyResult<Py<PyAny>> {
        let cfg = &self.cfg;
        let nodes = py.detach(|| core::render_ast(&text, cfg));
        let list = PyList::empty(py);
        for n in &nodes {
            list.append(ast_node_to_py(py, n)?)?;
        }
        Ok(list.into_any().unbind())
    }

    fn render_batch(&self, py: Python<'_>, texts: Vec<String>) -> Vec<String> {
        let cfg = &self.cfg;
        py.detach(|| core::render_batch_html(&texts, cfg))
    }
}

#[pyfunction]
#[pyo3(signature = (text, escape=true, hard_wrap=false, plugins=None))]
fn html(
    py: Python<'_>,
    text: String,
    escape: bool,
    hard_wrap: bool,
    plugins: Option<Vec<String>>,
) -> PyResult<String> {
    let plugin_cfg = match plugins {
        Some(names) => PluginConfig::from_names(&names).map_err(PyValueError::new_err)?,
        None => PluginConfig::default(),
    };
    let cfg = RenderConfig {
        escape,
        hard_wrap,
        plugins: plugin_cfg,
    };
    Ok(py.detach(|| core::render_html(&text, &cfg)))
}

#[pyfunction]
#[pyo3(signature = (texts, escape=true, hard_wrap=false, plugins=None))]
fn render_batch(
    py: Python<'_>,
    texts: Vec<String>,
    escape: bool,
    hard_wrap: bool,
    plugins: Option<Vec<String>>,
) -> PyResult<Vec<String>> {
    let plugin_cfg = match plugins {
        Some(names) => PluginConfig::from_names(&names).map_err(PyValueError::new_err)?,
        None => PluginConfig::default(),
    };
    let cfg = RenderConfig {
        escape,
        hard_wrap,
        plugins: plugin_cfg,
    };
    Ok(py.detach(|| core::render_batch_html(&texts, &cfg)))
}

pub fn register_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyMarkdownEngine>()?;
    m.add_function(wrap_pyfunction!(html, m)?)?;
    m.add_function(wrap_pyfunction!(render_batch, m)?)?;
    Ok(())
}
