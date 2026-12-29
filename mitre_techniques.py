
import streamlit as st
import pandas as pd
import json
from pathlib import Path
from typing import Dict, Any

def load_mitre_data() -> pd.DataFrame:
    try:
        mitre_path = Path(__file__).resolve().with_name("mitre_techniques.json")
        with mitre_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return pd.DataFrame(data)
    except Exception as e:
        st.error(f"Failed to load MITRE data: {str(e)}")
        st.stop()

def initialize_mitre_session_state():
    if 'mitre_to_detection' not in st.session_state:
        st.session_state.mitre_to_detection = None
    if 'mitre_to_research' not in st.session_state:
        st.session_state.mitre_to_research = None
    if 'trigger_tab' not in st.session_state:
        st.session_state.trigger_tab = None

def handle_detection_click(row: Dict[str, Any]) -> None:
    st.session_state.mitre_to_detection = {
        "ID": row['ID'],
        "Name": row['Name'],
        "Tactic": row['Tactics'],
        "Platforms": row['platforms'],
         "Technique": f"{row['ID']} - {row['Name']}",
        "Description": row['description'],
        "Detection": row.get('detection', ''),

        "auto_run": True,
        "from_mitre": True
    }
    st.session_state.trigger_tab = "Detection"
    st.rerun()

def handle_research_click(row: Dict[str, Any]) -> None:
    st.session_state.mitre_to_research = {
        "query": f"""## MITRE Technique Analysis Request

**Technique**: {row['ID']} - {row['Name']}
**Tactic**: {row.get('Tactics', 'N/A')}
**Platforms**: {row.get('platforms', 'N/A')}

### Description:
{row.get('description', 'No description available')}

### Detection Guidance:
{row.get('detection', 'No detection guidance available')}

### Analysis Request:
Provide recent threat intelligence, detection methods, and mitigation strategies for this technique.""",
        "auto_run": True
    }
    st.session_state.trigger_tab = "Research"
    st.rerun()

def render_technique_details(row: Dict[str, Any]) -> None:
    with st.expander(f"{row['ID']}: {row['Name']}"):
        st.markdown(f"**Tactic:** {row['Tactics']}")
        st.markdown(f"**Platforms:** {row['platforms']}")
        if pd.notna(row.get("Data Sources")):
            st.markdown(f"**Data Sources:** {row['Data Sources']}")

        st.markdown("**Description:**")
        st.info(row['description'])

        st.markdown("**Detection Guidance:**")
        st.info(row.get('detection', 'No detection guidance available'))

        col1, col2 = st.columns(2)
        with col1:
            if st.button(
                f"Generate Detection for {row['ID']}",
                key=f"gen_{row['ID']}",
                help="Switch to Detection tab with this technique pre-loaded and auto-run"
            ):
                handle_detection_click(row)
        with col2:
            if st.button(
                f"Research {row['ID']}",
                key=f"res_{row['ID']}",
                help="Switch to Research tab with this technique as context"
            ):
                handle_research_click(row)

def render_mitre_techniques_tab():
    st.header("MITRE ATT&CK Techniques Explorer")
    initialize_mitre_session_state()

    try:
        df = load_mitre_data()

        col1, col2, col3 = st.columns(3)
        with col1:
            tactic_filter = st.selectbox(
                "Choose Tactic",
                ["All"] + sorted(df["Tactics"].dropna().unique()),
                key="mitre_tactic_filter"
            )
        with col2:
            platforms = sorted(set(
                p.strip() for lst in df["platforms"].dropna().str.split(r",\s*") for p in lst
            ))
            platform_filter = st.multiselect(
                "Choose Platform(s)",
                platforms,
                key="mitre_platform_filter"
            )
        with col3:
            technique_options = ["All"] + [f"{row.ID} — {row.Name}" for _, row in df.iterrows()]
            technique_choice = st.selectbox(
                "Choose Technique",
                technique_options,
                key="mitre_technique_filter"
            )
        filtered_df = df.copy()
        if tactic_filter != "All":
            filtered_df = filtered_df[filtered_df["Tactics"] == tactic_filter]
        if platform_filter:
            filtered_df = filtered_df[
                filtered_df["platforms"].str.contains('|'.join(platform_filter), na=False)
            ]
        if technique_choice != "All":

            tech_id = technique_choice.split(" — ")[0]
            filtered_df = filtered_df[(filtered_df["ID"] == tech_id) | (filtered_df["Name"] == technique_choice.split(" — ")[1])]

        st.markdown(f"**Showing {len(filtered_df)} techniques**")

        for _, row in filtered_df.iterrows():
            render_technique_details(row)

    except Exception as e:
        st.error(f"Error displaying techniques: {str(e)}")
