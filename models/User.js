const mongoose = require('mongoose')

const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true },
  password: String,
  fatherName: String,
  motherName: String,
  address: String,
  contactNumber: String,
  schoolCollege: String,
  qualification: String,
  idProofNumber: String,
  idProofPhoto: String, // store file path or URL
  profilePhoto: String  // store file path or URL
})

module.exports = mongoose.model('User', userSchema)
