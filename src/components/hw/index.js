// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: the hardware row forms. Controlled components ({ value, onChange, choices, ctx }); their models (from the
// config, back to the API's body) are in src/lib/hw.js. PROV-01's create wizard reuses both.
export { default as ProcessorForm } from './ProcessorForm'
export { default as MemoryForm } from './MemoryForm'
export { default as DiskForm } from './DiskForm'
export { default as NewDiskForm } from './NewDiskForm'
export { default as NetForm } from './NetForm'
export { default as CdromForm } from './CdromForm'
export { default as BootForm } from './BootForm'
export { default as FirmwareForm } from './FirmwareForm'
export { PciForm, UsbForm, DevicesForm, RawDevice } from './DeviceForms'
export { DisplayForm, AgentForm } from './DisplayForm'
export { default as CloudInitForm } from './CloudInitForm'
export { Field, TextField, SelectField, CheckField, Notes } from './fields'
// PROV-01 (L2): the New VM page's pieces, moved here to share VM-01's forms.
export { default as IsoPicker } from './IsoPicker'
export { NewDiskList, NewNicList } from './NewDeviceLists'
